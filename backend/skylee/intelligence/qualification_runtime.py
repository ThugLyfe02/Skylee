"""Opt-in operator-owned qualification controls. Never accepts model-issued authority."""
from __future__ import annotations
import hashlib, json, os, time, math, asyncio
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .scheduler import fingerprint


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class QualificationCircuit:
    """Signed allowlist of provider fingerprints, refreshed at every admission.

    The trusted operator must distribute a current file and public key to every
    replica. In-process revision fencing does not survive a process restart.
    """
    def __init__(self, path=None, key_hex=None, clock=time.time):
        self.path=path; self.key_hex=key_hex; self.clock=clock
        self.revision=-1; self.last_digest=None
        self.shared=os.getenv("SKYLEE_QUALIFICATION_SHARED", "false").lower()=="true"

    @classmethod
    def from_env(cls):
        return cls(os.getenv('SKYLEE_QUALIFICATION_POLICY'),os.getenv('SKYLEE_QUALIFICATION_KEY'))

    @property
    def enabled(self):return bool(self.path or self.key_hex or self.shared)

    @property
    def anchor_key(self):return "qualification:anchor:v1:"+hashlib.sha256(bytes.fromhex(self.key_hex)).hexdigest()

    def allowed(self, provider):
        if not self.enabled:return True
        try:
            with Path(self.path).open('rb') as f: raw=f.read(262145)
            if len(raw)>262144:return False
            envelope=json.loads(raw); statement=envelope['statement']
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.key_hex)).verify(bytes.fromhex(envelope['signature']),canonical(statement))
            if set(statement)!={'version','revision','issued_at','expires_at','eligible'} or type(statement['version']) is not int or statement['version']!=1:return False
            revision=statement['revision']; issued=statement['issued_at']; expires=statement['expires_at']; now=self.clock()
            if any(type(v) is not int for v in (revision,issued,expires)) or not 0<=revision<=9007199254740991 or not issued<=now<expires or not 0<expires-issued<=86400:return False
            eligible=statement['eligible']
            if not isinstance(eligible,list) or len(eligible)>512 or any(not isinstance(x,str) or len(x)!=64 or any(c not in '0123456789abcdef' for c in x) for x in eligible) or len(set(eligible))!=len(eligible):return False
            d=digest(statement)
            if revision<self.revision or (revision==self.revision and d!=self.last_digest):return False
            self.revision=revision;self.last_digest=d
            return fingerprint(provider) in eligible
        except Exception:return False

    async def permits(self, provider, redis):
        if not self.allowed(provider):return False
        if not self.shared:return True
        # Capture synchronously before the first await. The operator activates the
        # exact signed statement, not just its revision. Missing state fails closed.
        expected=f"{self.revision}:{self.last_digest}"
        try:
            actual=await asyncio.wait_for(redis.get(self.anchor_key),.25)
            if isinstance(actual,bytes):actual=actual.decode('ascii')
            return actual==expected
        except Exception:return False


def freshness_weight(base, observed_at, now, half_life, withdrawn=False, conflict=False):
    if any(not math.isfinite(x) for x in (base,observed_at,now,half_life)) or not 0<=base<=1 or half_life<=0 or observed_at>now:raise ValueError('Invalid freshness inputs')
    return 0.0 if withdrawn or conflict else base*2**(-(now-observed_at)/half_life)


def tribunal(verdicts, required):
    """Aggregate explicitly enrolled independent verifier IDs; not an NLI model."""
    if type(required) is not int or required<2 or required>16:raise ValueError('Invalid quorum')
    ids=set(); labels=[]
    for item in verdicts:
        key=item['verifier']; label=item['label']
        if not isinstance(key,str) or not key or key in ids or label not in ('supported','contradicted','unknown'):raise ValueError('Invalid verdict')
        ids.add(key);labels.append(label)
    if len(labels)<required:return 'unverified'
    if 'contradicted' in labels:return 'contested'
    return 'supported_by_panel' if all(x=='supported' for x in labels) else 'unverified'
