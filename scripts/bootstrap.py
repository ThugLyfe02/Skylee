#!/usr/bin/env python3
"""Generate local-only secrets; issue short-lived local development tokens using stdlib."""
import argparse, base64, hashlib, hmac, json, os, secrets, time, uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ENV=ROOT/'.env'
def b64(x):return base64.urlsafe_b64encode(x).rstrip(b'=').decode()
def read_env():
    if not ENV.exists():raise SystemExit('Run: python scripts/bootstrap.py init')
    return dict(line.split('=',1) for line in ENV.read_text().splitlines() if line.strip() and not line.startswith('#') and '=' in line)
def init():
    if ENV.exists():raise SystemExit('.env exists; refusing to overwrite encryption keys')
    text=(ROOT/'.env.example').read_text();keys=['POSTGRES_PASSWORD','APP_DB_PASSWORD','WORKER_DB_PASSWORD','REDIS_PASSWORD','MINIO_ROOT_PASSWORD','AWS_SECRET_ACCESS_KEY','LOCAL_JWT_SECRET']
    for k in keys:text=text.replace(k+'=\n',k+'='+secrets.token_hex(32)+'\n')
    text=text.replace('LOCAL_MASTER_KEY=\n','LOCAL_MASTER_KEY='+base64.urlsafe_b64encode(os.urandom(32)).decode()+'\n')
    fd=os.open(ENV,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:f.write(text)
    print('Created .env; store its local encryption key securely. Never commit it.')
def token(args):
    env=read_env()
    if env.get('SKYLEE_MODE')!='local':raise SystemExit('Development tokens disabled in production')
    t=str(uuid.UUID(args.tenant));u=str(uuid.UUID(args.user));now=int(time.time());header=b64(b'{"alg":"HS256","typ":"JWT"}');claims=b64(json.dumps({'iss':'skylee-local','aud':'skylee','sub':u,'tenant_id':t,'role':args.role,'iat':now,'exp':now+args.minutes*60},separators=(',',':')).encode());body=f'{header}.{claims}';sig=b64(hmac.new(env['LOCAL_JWT_SECRET'].encode(),body.encode(),hashlib.sha256).digest());print(body+'.'+sig)
parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command',required=True);sub.add_parser('init');sub.add_parser('uuid');t=sub.add_parser('token');t.add_argument('--tenant',required=True);t.add_argument('--user',required=True);t.add_argument('--role',choices=['member','super_admin'],default='member');t.add_argument('--minutes',type=int,choices=range(1,61),default=30);args=parser.parse_args()
if args.command=='init':init()
elif args.command=='uuid':print(uuid.uuid4())
else:token(args)
