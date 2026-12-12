"""Offline, signed event-log verification. Never invokes an oracle or moves assets."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib,json
from typing import Annotated
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, StrictInt, model_validator
from .axiom_math import Input

Identifier=Annotated[str,Field(pattern=r'^[A-Za-z0-9_.-]{1,64}$')]
Digest=Annotated[str,Field(pattern=r'^[0-9a-f]{64}$')]
Timestamp=Annotated[str,Field(pattern=r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')]
GENESIS='0'*64
DOMAIN=b'SKYLEE-AXIOM-SIGNED-EVENT-v1\x00'

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(data):return hashlib.sha256(data).hexdigest()
def timestamp(value):
    return datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

class Transition(Input):
    source:Identifier
    event:Identifier
    target:Identifier
    signer:Identifier

class Policy(Input):
    contract_id:Identifier
    revision:StrictInt=Field(ge=1,le=2**31-1)
    signers:dict[Identifier,Digest]=Field(min_length=1,max_length=16)
    states:list[Identifier]=Field(min_length=1,max_length=64)
    initial:Identifier
    terminal:list[Identifier]=Field(default_factory=list,max_length=64)
    transitions:list[Transition]=Field(max_length=128)
    valid_from:Timestamp
    valid_until:Timestamp
    @model_validator(mode='after')
    def coherent(self):
        states=set(self.states); terminal=set(self.terminal)
        if len(states)!=len(self.states) or len(terminal)!=len(self.terminal) or self.initial not in states or not terminal<=states:raise ValueError('Invalid policy states')
        if timestamp(self.valid_from)>=timestamp(self.valid_until):raise ValueError('Invalid policy validity interval')
        if len({(x.source,x.event) for x in self.transitions})!=len(self.transitions):raise ValueError('Ambiguous transition')
        if len(set(self.signers.values()))!=len(self.signers):raise ValueError('Signer identities must use distinct public keys')
        for t in self.transitions:
            if t.source not in states or t.source in terminal or t.target not in states or t.signer not in self.signers:raise ValueError('Transition violates state or signer policy')
        return self

class Event(Input):
    policy_sha256:Digest
    sequence:StrictInt=Field(ge=1,le=256)
    prev_sha256:Digest
    event:Identifier
    signer:Identifier
    observed_at:Timestamp
    payload_sha256:Digest
    signature:str=Field(pattern=r'^[0-9a-f]{128}$')

class ProtocolModel(Input):
    policy:Policy
    events:list[Event]=Field(max_length=128)
    assumptions:str=Field(min_length=20,max_length=3000)

def policy_digest(policy):return sha(canonical(policy.model_dump(mode='json')))
def signing_bytes(event):
    data=event.model_dump(mode='json') if isinstance(event,Event) else dict(event)
    data.pop('signature',None)
    return DOMAIN+canonical(data)
def event_digest(event):return sha(DOMAIN+canonical(event.model_dump(mode='json')))

def verify(model:ProtocolModel):
    policy=model.policy; fingerprint=policy_digest(policy); state=policy.initial; prev=GENESIS; last=timestamp(policy.valid_from); end=timestamp(policy.valid_until); trace=[]
    transitions={(t.source,t.event):t for t in policy.transitions}
    for index,event in enumerate(model.events,1):
        if event.policy_sha256!=fingerprint or event.sequence!=index or event.prev_sha256!=prev:raise ValueError('Signed event chain binding or sequence invalid')
        observed=timestamp(event.observed_at)
        if not last<=observed<end:raise ValueError('Signed event time outside policy or out of order')
        t=transitions.get((state,event.event))
        if t is None or event.signer!=t.signer:raise ValueError('Event not authorized for current state')
        try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy.signers[event.signer])).verify(bytes.fromhex(event.signature),signing_bytes(event))
        except InvalidSignature as exc:raise ValueError('Invalid event signature') from exc
        prev=event_digest(event); trace.append({'sequence':index,'source':state,'target':t.target,'event':event.event,'signer':event.signer,'observed_at':event.observed_at,'event_sha256':prev,'payload_sha256':event.payload_sha256});state=t.target;last=observed
    return {'policy_sha256':fingerprint,'head_sha256':prev,'current_state':state,'terminal':state in policy.terminal,'events_verified':len(trace),'trace':trace,'external_actions_taken':False,'scope':'Offline verification of owner-declared public keys, signed event statements and policy transitions. Does not authenticate underlying external facts, enforce real-time release, provide zero knowledge, or authorize transactions.'}
