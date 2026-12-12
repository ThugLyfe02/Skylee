"""Idempotent tenant-scoped reindex of existing ready redacted parents."""
import argparse,asyncio
from uuid import UUID
from ..db import connect,scoped
from ..config import Settings
from .temporal import index_parents

async def backfill(tenant):
    pool=await connect(Settings().db);after=None;total=0
    try:
        while True:
            async with scoped(pool,tenant) as c:
                rows=await c.fetch('''SELECT p.tenant_id,p.id,p.file_id,p.owner_id,p.page,p.ordinal,p.text_redacted,p.content_hash FROM parent_chunks p JOIN user_files f ON f.tenant_id=p.tenant_id AND f.id=p.file_id AND f.owner_id=p.owner_id WHERE p.tenant_id=$1 AND f.state='ready' AND ($2::uuid IS NULL OR p.id>$2) ORDER BY p.id LIMIT 200 FOR SHARE OF p,f''',tenant,after)
                if not rows:break
                await index_parents(c,[tuple(x.values()) for x in rows]);after=rows[-1]['id'];total+=len(rows)
        print(f'Indexed {total} parents; observation dates reflect indexing time, not historical ingestion.')
    finally:await pool.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--tenant',type=UUID,required=True);args=p.parse_args();asyncio.run(backfill(args.tenant))
