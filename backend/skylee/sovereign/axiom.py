"""AXIOM typed, owner-bound calculations and reproducible analysis adapters."""
from __future__ import annotations
import asyncio
from uuid import UUID
from pydantic import Field, StrictBool, StrictInt, model_validator
from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha, save_replay_record, bounded_file
from . import axiom_math as math, axiom_protocol as protocol, axiom_engineering as engineering, axiom_audio as audio

from . import axiom_hardening as hard
from . import axiom_frontier as frontier
from . import axiom_genome as genome
from . import axiom_institution as institution
from . import axiom_constitution as constitution

VERSION='axiom-v7.0'
HARD_VERSION='axiom-v7.1'
class Bound(Request):
    evidence:list[Quote]=Field(min_length=1,max_length=16)
    owner_approved:StrictBool
    @model_validator(mode='after')
    def bounded(self):
        if not self.owner_approved:raise ValueError('Explicit owner review required')
        if sum(len(q.text.encode()) for q in self.evidence)>32000: raise ValueError('Evidence exceeds AXIOM budget')
        return self
class World(Bound):
    model:math.WorldModel
class Sheaf(Bound):
    model:math.SheafModel
class Fork(Bound):
    model:math.ForkModel
class Match(Bound):
    model:math.MatchModel

class Premises(Bound):
    model:math.PremiseModel
    @model_validator(mode='after')
    def refs(self):
        if any(i>=len(self.evidence) for p in self.model.premises for i in p.evidence_indices):raise ValueError('Premise evidence reference not supplied')
        return self
class Negotiate(Bound):
    model:math.NegotiationModel
class Meta(Bound):
    model:math.MetaModel

class Protocol(Bound):
    model:protocol.ProtocolModel
class Defense(Bound):
    model:engineering.DefenseModel
class Factory(Bound):
    model:engineering.FactoryModel

class Audio(Bound):
    file_id:UUID
    file_sha256:str=Field(pattern=r'^[0-9a-f]{64}$')
    frame_ms:StrictInt=Field(default=250,ge=100,le=1000)
    participants_authorized:StrictBool
    @model_validator(mode='after')
    def consent(self):
        if not self.participants_authorized:raise ValueError('Participant authorization required')
        return self

OPERATIONS={'axiom.audio':Audio,'axiom.protocol':Protocol,'axiom.defense':Defense,'axiom.factory':Factory,'axiom.premises':Premises,'axiom.negotiate':Negotiate,'axiom.meta':Meta,'axiom.world':World,'axiom.glue':Sheaf,'axiom.fork':Fork,'axiom.match':Match}
CONSENTS={'axiom.audio':'memory','axiom.protocol':'simulation','axiom.defense':'simulation','axiom.factory':'artifact_execution','axiom.premises':'memory','axiom.negotiate':'simulation','axiom.meta':'training','axiom.world':'simulation','axiom.glue':'memory','axiom.fork':'simulation','axiom.match':'memory'}
FUNCTIONS={'axiom.protocol':protocol.verify,'axiom.defense':engineering.defense,'axiom.factory':engineering.factory,'axiom.premises':math.assess_premises,'axiom.negotiate':math.negotiate,'axiom.meta':math.meta_adapt,'axiom.world':math.free_energy,'axiom.glue':math.glue,'axiom.fork':math.fork,'axiom.match':math.match}

# Keep historical operation versions stable so V7 records remain replayable.
HARD_MODELS={
    'axiom.claims':hard.ClaimModel,'axiom.benchmark':hard.Benchmark,
    'axiom.qualify':hard.Qualification,'axiom.regression':hard.Failure,
    'axiom.budget':hard.Budget,'axiom.invalidate':hard.Invalidation,
    'axiom.specialist':hard.Specialist,'axiom.attribution':hard.Attribution,
}
for name, model_type in HARD_MODELS.items():
    OPERATIONS[name]=type(model_type.__name__+'Bound',(Bound,),{'__module__':__name__,'__annotations__':{'model':model_type}})
    CONSENTS[name]='memory'
FUNCTIONS.update({'axiom.benchmark':hard.benchmark,'axiom.qualify':hard.qualify,'axiom.budget':hard.plan,'axiom.invalidate':hard.invalidate,'axiom.specialist':hard.specialist,'axiom.attribution':hard.attribution})

for name, model_type in frontier.MODELS.items():
    OPERATIONS[name]=type(model_type.__name__+'Bound',(Bound,),{'__module__':__name__,'__annotations__':{'model':model_type}})
    CONSENTS[name]='memory'
FUNCTIONS.update(frontier.FUNCTIONS)

for name, model_type in genome.MODELS.items():
    OPERATIONS[name]=type(model_type.__name__+'Bound',(Bound,),{'__module__':__name__,'__annotations__':{'model':model_type}})
    CONSENTS[name]='memory'
FUNCTIONS.update(genome.FUNCTIONS)

for name, model_type in institution.MODELS.items():
    OPERATIONS[name]=type(model_type.__name__+'Bound',(Bound,),{'__module__':__name__,'__annotations__':{'model':model_type}})
    CONSENTS[name]='memory'
FUNCTIONS.update(institution.FUNCTIONS)

for name, model_type in constitution.MODELS.items():
    OPERATIONS[name]=type(model_type.__name__+'Bound',(Bound,),{'__module__':__name__,'__annotations__':{'model':model_type}})
    CONSENTS[name]='memory'
FUNCTIONS.update(constitution.FUNCTIONS)

async def calculate(ctx, operation, payload):
    request=OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent(CONSENTS[operation])
    sources=Sources(ctx)
    bindings=[await sources.quote(q) for q in request.evidence]
    if operation=='axiom.audio':
        data,_=await bounded_file(ctx,request.file_id,request.file_sha256,maximum=512000)
        result=await asyncio.to_thread(audio.analyze,data,request.frame_ms)
    elif operation in constitution.BOUND_FUNCTIONS:
        result=await asyncio.to_thread(constitution.BOUND_FUNCTIONS[operation],request.model,bindings)
    elif operation in institution.BOUND_FUNCTIONS:
        result=await asyncio.to_thread(institution.BOUND_FUNCTIONS[operation],request.model,bindings)
    elif operation=='axiom.aletheia':
        result=await asyncio.to_thread(genome.compile_knowledge,request.model,bindings)
    elif operation=='axiom.ground_truth':
        result=await asyncio.to_thread(frontier.ground_truth,request.model,bindings)
    elif operation in ('axiom.claims','axiom.regression'):
        fn=hard.claims if operation=='axiom.claims' else hard.regression
        result=await asyncio.to_thread(fn,request.model,bindings)
    else:
        result=await asyncio.to_thread(FUNCTIONS[operation],request.model)
    if operation=='axiom.premises':
        for row in result['premises']:row['citations']=[bindings[i]['citation'] for i in row['evidence_indices']]
    await sources.revalidate()
    return {'version':'axiom-v7.7' if operation in constitution.MODELS else 'axiom-v7.6' if operation in institution.MODELS else 'axiom-v7.5' if operation in genome.MODELS else 'axiom-v7.2' if operation in frontier.MODELS else HARD_VERSION if operation in HARD_MODELS else VERSION,'operation':operation,'request':request.model_dump(mode='json'),'source_bindings':bindings,'result':result}

async def perform(ctx,operation,payload):
    value=await calculate(ctx,operation,payload)
    parents=[UUID(q['source_id']) for q in value['source_bindings']]
    if operation=='axiom.audio':parents.append(UUID(value['request']['file_id']))
    rid=await save_replay_record(ctx,operation,value,parents)
    return {'record_id':str(rid),'payload_sha256':sha(value),**value}

async def analysis_context(ctx,record_id):
    sources=Sources(ctx)
    record=await sources.get(record_id)
    operation=record['kind']
    if operation not in OPERATIONS: raise ValueError('Not an AXIOM computation')
    saved=record['payload']
    value=await calculate(ctx,operation,saved['request'])
    if canonical(value)!=canonical(saved): raise ValueError('AXIOM replay mismatch')
    await sources.revalidate()
    result=value['result'];model=value['request'].get('model')
    if operation=='axiom.audio':
        model={k:value['request'][k] for k in ('file_id','file_sha256','frame_ms','participants_authorized')}
        result={**result,'frames':sorted(result['frames'],key=lambda r:(-r['clipped_samples'],r['start_ms']))[:8],'full_frame_count':len(result['frames']),'summary_only':True}
    return {'kind':operation,'result':result,'model':model,'source_bindings':value['source_bindings'],'verification':{'deterministic_replay_matches':True,'sources_revalidated':True,'real_world_truth_proven':False}}
