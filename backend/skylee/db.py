from contextlib import asynccontextmanager
import json
import asyncpg

async def connect(dsn):
    async def init(conn):
        await conn.execute('SET search_path=skylee,public')
        await conn.set_type_codec('jsonb',encoder=json.dumps,decoder=json.loads,schema='pg_catalog')
    return await asyncpg.create_pool(dsn,min_size=1,max_size=12,init=init,command_timeout=30,server_settings={'search_path':'skylee,public'})

@asynccontextmanager
async def scoped(pool, tenant):
    async with pool.acquire() as c:
        async with c.transaction():
            await c.execute("SELECT set_config('skylee.tenant',$1,true)",str(tenant))
            yield c

async def audit(c,tenant,actor,event,resource=None,metadata=None):
    await c.fetchval('SELECT append_audit($1,$2,$3,$4,$5)',tenant,actor,event,resource,metadata or {})

async def enroll(pool,p):
    async with scoped(pool,p.tenant) as c:
        await c.execute('INSERT INTO tenants(id) VALUES($1) ON CONFLICT DO NOTHING',p.tenant)
        await c.execute('INSERT INTO users(tenant_id,id) VALUES($1,$2) ON CONFLICT DO NOTHING',p.tenant,p.user)

def vector(v): return '['+','.join(format(float(x),'.8g') for x in v)+']'
