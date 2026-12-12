"""Operator-only signed policy activation; no automatic initialization on loss."""
import argparse, asyncio, json, os, time, hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from axiom_custody import canonical

# Compare revisions atomically; no expiration and no implicit initialization.
ACTIVATE = '''local old=redis.call('GET',KEYS[1]); if not old then if ARGV[3]~='initialize' then return -1 end else local r=tonumber(string.match(old,'^(%d+):[0-9a-f]+$')); if not r then return -2 end; if r>tonumber(ARGV[1]) or (r==tonumber(ARGV[1]) and old~=ARGV[2]) then return 0 end end; redis.call('SET',KEYS[1],ARGV[2]); return 1'''

def activation(policy,key,now):
    if len(policy)>262144:raise ValueError('Oversized policy')
    env=json.loads(policy);s=env['statement'];Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(env['signature']),canonical(s))
    if set(s)!={'version','revision','issued_at','expires_at','eligible'} or type(s['version']) is not int or s['version']!=1:raise ValueError('Invalid policy schema')
    r,i,e=(s[k] for k in ('revision','issued_at','expires_at'))
    if any(type(v) is not int for v in (r,i,e)) or not 0<=r<=9007199254740991 or not i<=now<e or not 0<e-i<=86400:raise ValueError('Invalid revision/time')
    a=s['eligible']
    if not isinstance(a,list) or len(a)>512 or any(not isinstance(v,str) or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in a) or len(set(a))!=len(a):raise ValueError('Invalid eligible list')
    return 'qualification:anchor:v1:'+hashlib.sha256(key).hexdigest(),str(r),str(r)+':'+hashlib.sha256(canonical(s)).hexdigest()

async def main():
    from redis.asyncio import Redis
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('policy',type=Path);p.add_argument('--public-key',required=True);p.add_argument('--initialize',action='store_true');a=p.parse_args()
    with a.policy.open('rb') as f:raw=f.read(262145)
    k,r,v=activation(raw,bytes.fromhex(a.public_key),time.time())
    client=Redis.from_url(os.environ['REDIS_URL'],socket_timeout=2)
    try:
        result=await client.eval(ACTIVATE,1,k,r,v,'initialize' if a.initialize else 'advance')
        if result!=1:raise SystemExit(f'Activation rejected: {result}')
        print('Activated',v)
    finally:await client.aclose()
if __name__=='__main__':asyncio.run(main())
