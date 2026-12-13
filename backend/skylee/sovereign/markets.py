"""LMSR markets with virtual credits, conservative billing and replayable trades."""
from __future__ import annotations

import math
from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha, save_replay_record

VERSION = "virtual-lmsr-v1"
NAME = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"


class Forecaster(Request):
    id: str = Field(pattern=NAME)
    description: str = Field(min_length=10, max_length=1000)
    budget_micros: int = Field(ge=1000000, le=1000000000000)


class Open(Request):
    claim: str = Field(min_length=10, max_length=2000)
    outcomes: list[str] = Field(min_length=2, max_length=8)
    resolution_rule: str = Field(min_length=20, max_length=3000)
    closes_at: datetime
    liquidity_micros: int = Field(default=100000000, ge=1000000, le=10000000000)
    forecasters: list[Forecaster] = Field(min_length=1, max_length=16)
    source_quotes: list[Quote] = Field(min_length=1, max_length=12)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def approved(self):
        import re
        if not self.owner_approved or self.closes_at.tzinfo is None:
            raise ValueError("Market requires explicit approval and timezone-aware close time")
        if len(set(self.outcomes))!=len(self.outcomes) or any(not re.fullmatch(NAME,x) for x in self.outcomes):
            raise ValueError("Outcomes require unique bounded identifiers")
        if len({x.id for x in self.forecasters})!=len(self.forecasters): raise ValueError("Forecaster identifiers must be unique")
        return self


class Trade(Request):
    market_id: UUID
    expected_revision: int = Field(ge=1, le=501)
    forecaster: str = Field(pattern=NAME)
    outcome: str = Field(pattern=NAME)
    shares_micros: int = Field(ge=1, le=40000000000)
    maximum_cost_micros: int = Field(ge=1, le=1000000000000)
    forecast: list[float] = Field(min_length=2, max_length=8)
    evidence: Quote
    owner_approved: StrictBool

    @model_validator(mode="after")
    def probabilities(self):
        if not self.owner_approved or any(not 0<=p<=1 for p in self.forecast) or not math.isclose(math.fsum(self.forecast),1,abs_tol=1e-10,rel_tol=0):
            raise ValueError("Trade requires approval and a normalized recorded forecast")
        return self


class Resolve(Request):
    market_id: UUID
    expected_revision: int = Field(ge=1, le=501)
    realized_outcome: str = Field(pattern=NAME)
    outcome_evidence: Quote
    owner_verified_resolution: StrictBool


class Inspect(Request):
    market_id: UUID


OPERATIONS={"market.open":Open,"market.trade":Trade,"market.resolve":Resolve,"market.report":Inspect}
CONSENTS={name:"memory" for name in OPERATIONS}


def prices(q,liquidity):
    maximum=max(q); weights=[math.exp((x-maximum)/liquidity) for x in q]; total=math.fsum(weights)
    return [x/total for x in weights]


def cost(q,liquidity,index,shares):
    if type(shares) is not int or not 1<=shares<=4*liquidity:
        raise ValueError("One trade is limited to four liquidity units")
    p=prices(q,liquidity)[index]
    continuous=liquidity*math.log1p(p*math.expm1(shares/liquidity))
    # Round upward and charge at least one microcredit, including when an
    # extreme price underflows. Buying subprecision shares is never free.
    # Domain bounds keep the floating arithmetic error far below one microcredit.
    # An extra guard microcredit is explicit; budget arithmetic itself is integer.
    billed=max(1,math.ceil(continuous)+1)
    return billed,continuous


def initial(request: Open):
    n=len(request.outcomes)
    return {"protocol":VERSION,"status":"open","revision":1,"definition":request.model_dump(mode="json"),
            "q_micros":[0]*n,"collected_micros":0,"trades":0,
            "accounts":{f.id:{"balance_micros":f.budget_micros,"spent_micros":0,"positions_micros":[0]*n,"last_forecast":None,"trade_count":0} for f in request.forecasters},
            "resolution":None}


def apply_trade(state,request: Trade):
    import copy
    if state["status"]!="open" or request.expected_revision!=state["revision"] or state["trades"]>=500:
        raise ValueError("Market is closed, revision changed or trade bound reached")
    definition=Open.model_validate(state["definition"])
    if request.forecaster not in state["accounts"] or request.outcome not in definition.outcomes or len(request.forecast)!=len(definition.outcomes):
        raise ValueError("Unknown forecaster/outcome or mismatched forecast vector")
    index=definition.outcomes.index(request.outcome)
    billed,continuous=cost(state["q_micros"],definition.liquidity_micros,index,request.shares_micros)
    if billed>request.maximum_cost_micros or billed>state["accounts"][request.forecaster]["balance_micros"]:
        raise ValueError("Slippage limit or virtual-credit budget exceeded")
    updated=copy.deepcopy(state); account=updated["accounts"][request.forecaster]
    account["balance_micros"]-=billed; account["spent_micros"]+=billed
    account["positions_micros"][index]+=request.shares_micros; account["last_forecast"]=list(request.forecast); account["trade_count"]+=1
    updated["q_micros"][index]+=request.shares_micros; updated["collected_micros"]+=billed
    updated["trades"]+=1; updated["revision"]+=1
    report={"forecaster":request.forecaster,"outcome":request.outcome,"shares_micros":request.shares_micros,
            "cost_micros":billed,"continuous_lmsr_cost_micros":continuous,"rounding":"ceiling_plus_one_guard_microcredit",
            "prices_before":prices(state["q_micros"],definition.liquidity_micros),"prices_after":prices(updated["q_micros"],definition.liquidity_micros),
            "revision":updated["revision"]}
    return updated,report


def resolve(state,request: Resolve,binding):
    import copy
    definition=Open.model_validate(state["definition"])
    if not request.owner_verified_resolution or state["status"]!="open" or request.expected_revision!=state["revision"] or request.realized_outcome not in definition.outcomes:
        raise ValueError("Resolution requires an open exact revision, known outcome and reviewed evidence")
    updated=copy.deepcopy(state); index=definition.outcomes.index(request.realized_outcome); payouts=[]
    for name,account in updated["accounts"].items():
        payout=account["positions_micros"][index]; account["balance_micros"]+=payout
        forecast=account["last_forecast"]
        brier=math.fsum((p-(1 if i==index else 0))**2 for i,p in enumerate(forecast)) if forecast is not None else None
        payouts.append({"forecaster":name,"payout_micros":payout,"net_profit_micros":payout-account["spent_micros"],
                        "last_forecast_brier":brier,"forecast_count_scored":1 if forecast is not None else 0})
    updated["status"]="resolved"; updated["revision"]+=1
    updated["resolution"]={"outcome":request.realized_outcome,"evidence":binding,"payouts":payouts,
                           "authority":"owner_verified_resolution_with_exact_quote", "factual_truth_established_by_software":False}
    return updated,updated["resolution"]


def report(state):
    definition=Open.model_validate(state["definition"])
    return {"method":VERSION,"status":state["status"],"revision":state["revision"],"claim":definition.claim,
            "outcomes":[{"outcome":o,"market_price":p} for o,p in zip(definition.outcomes,prices(state["q_micros"],definition.liquidity_micros))],
            "trades":state["trades"],"accounts":state["accounts"],"collected_micros":state["collected_micros"],"resolution":state["resolution"],
            "continuous_market_maker_loss_bound_micros":definition.liquidity_micros*math.log(len(definition.outcomes)),
            "max_current_outcome_liability_micros":max(state["q_micros"])-state["collected_micros"],
            "currency":"virtual_credits_only", "prices_are_calibrated_probabilities":False,
            "scope":"LMSR prices reflect this enrolled roster, evidence and virtual budgets; one resolved claim is not a calibration study."}


async def root_binding(sources,state,row):
    value=(await sources.get(row["record_id"],"market.definition"))["payload"]
    if value["definition"]!=state["definition"] or value["market_id"]!=str(row["id"]): raise ValueError("Market definition changed")
    definition=Open.model_validate(state["definition"])
    bindings=[await sources.quote(q) for q in definition.source_quotes]
    if bindings!=value["source_bindings"]: raise ValueError("Market source bindings changed")
    if row["latest_record_id"]!=row["record_id"]: await sources.get(row["latest_record_id"])
    return definition


async def perform(ctx,operation,payload):
    from . import market_state
    request=OPERATIONS[operation].model_validate(payload); await ctx.require_consent("memory"); sources=Sources(ctx)
    now=datetime.now(timezone.utc)
    if isinstance(request,Open):
        if not 60<=(request.closes_at-now).total_seconds()<=365*86400: raise ValueError("Market close must be between one minute and one year ahead")
        ctx.require_valid_until(request.closes_at)
        bindings=[await sources.quote(q) for q in request.source_quotes]
        market_id=uuid4(); state=initial(request)
        value={"market_id":str(market_id),"definition":request.model_dump(mode="json"),"source_bindings":bindings}
        await sources.revalidate(); rid=await save_replay_record(ctx,"market.definition",value,list({q.source_id for q in request.source_quotes}))
        await market_state.stage_open(ctx,market_id,rid,state)
        return {"record_id":str(rid),"market_id":str(market_id),"payload_sha256":sha(value),"result":report(state)}
    row,state=await market_state.read(ctx,request.market_id)
    definition=await root_binding(sources,state,row)
    if isinstance(request,Trade):
        if now>=definition.closes_at: raise ValueError("Market trading window has closed")
        ctx.require_valid_until(definition.closes_at)
        evidence=await sources.quote(request.evidence)
        updated,trade=apply_trade(state,request)
        value={"market_id":str(request.market_id),"request":request.model_dump(mode="json"),"evidence":evidence,"trade":trade,
               "before_state_sha256":sha(state),"after_state_sha256":sha(updated)}
        kind="market.trade"; parents=[row["record_id"],row["latest_record_id"],request.evidence.source_id]
    elif isinstance(request,Resolve):
        if now<definition.closes_at: raise ValueError("Resolution is only available after market close")
        evidence=await sources.quote(request.outcome_evidence)
        updated,resolution=resolve(state,request,evidence)
        value={"market_id":str(request.market_id),"request":request.model_dump(mode="json"),"resolution":resolution,
               "before_state_sha256":sha(state),"after_state_sha256":sha(updated)}
        kind="market.resolution"; parents=[row["record_id"],row["latest_record_id"],request.outcome_evidence.source_id]
    else:
        value={"market_id":str(request.market_id),"state_sha256":sha(state),"result":report(state),
               "snapshot_revision":state["revision"],"current_at_computation":now.isoformat()}
        kind="market.report"; parents=[row["record_id"],row["latest_record_id"]]; updated=None
    await sources.revalidate(); rid=await save_replay_record(ctx,kind,value,list(set(parents)))
    if updated is not None: await market_state.stage_update(ctx,row,state,updated,rid,request)
    else: ctx.pending_effects.append(("market_snapshot",request.market_id,row["revision"],row["state_sha256"]))
    return {"record_id":str(rid),"market_id":str(request.market_id),"kind":kind,"payload_sha256":sha(value),
            "result":report(updated or state),"details":value}


async def analysis_context(ctx,identifier):
    from . import market_state
    await ctx.require_consent("memory"); sources=Sources(ctx)
    value=(await sources.get(identifier,"market.report"))["payload"]
    row,state=await market_state.read(ctx,UUID(value["market_id"]))
    definition=await root_binding(sources,state,row)
    if state["revision"]!=value["snapshot_revision"] or sha(state)!=value["state_sha256"] or report(state)!=value["result"]:
        raise ValueError("Market report is stale; create a current report")
    ctx.pending_effects.append(("market_snapshot",row["id"],row["revision"],row["state_sha256"]))
    await sources.revalidate()
    return {"citation":f"[Record:{identifier}:market]","kind":"market.report","result":value["result"],
            "model":definition.model_dump(mode="json"),"source_bindings":[await sources.quote(q) for q in definition.source_quotes],
            "scope":"Virtual market odds, uncalibrated. Owner-reviewed resolution, no monetary trades."}
