"""Bounded live delivery. The global bus never carries prompt text or file contents."""
import asyncio, json, time
from uuid import UUID
from contextlib import suppress
from fastapi import APIRouter,WebSocket,Request,HTTPException,Depends
from pydantic import BaseModel,ConfigDict,Field
from .auth import require_admin
from .db import scoped,audit,enroll

class TelemetryPublisher:
    def __init__(self,redis):
        self.redis=redis; self.queue=asyncio.Queue(maxsize=2048);self.dropped=0;self.task=None;self.down_until=0
    def start(self): self.task=asyncio.create_task(self._run())
    def emit(self,tenant,user,kind,**metadata):
        event={'type':kind,'user_id':str(user),'ts':int(time.time()*1000),**metadata}
        self._offer(f'telemetry:{tenant}:firehose',event)
    def share(self,tenant,session,kind,**content):
        self._offer(f'telemetry:{tenant}:share:{session}',{'type':kind,'ts':int(time.time()*1000),**content})
    def _offer(self,channel,event):
        try: self.queue.put_nowait((channel,event))
        except asyncio.QueueFull: self.dropped+=1
    async def _run(self):
        while True:
            channel,event=await self.queue.get()
            try:
                if time.monotonic()<self.down_until: self.dropped+=1; continue
                if channel.endswith(':firehose') and event.get('session_id'):
                    activity=channel.replace('telemetry:','presence:').replace(':firehose',':activity:'+event['session_id'])
                    if event['type'] in ('llm.start','llm.chunk','file.upload_started'):
                        phase='UPLOADING' if event['type']=='file.upload_started' else 'GENERATING'
                        await asyncio.wait_for(self.redis.set(activity,phase,ex=120),.1)
                    elif event['type'] in ('llm.end','file.uploaded'):
                        await asyncio.wait_for(self.redis.delete(activity),.1)
                await asyncio.wait_for(self.redis.publish(channel,json.dumps(event,separators=(',',':'))),0.2)
            except Exception:
                self.dropped+=1; self.down_until=time.monotonic()+2
            finally: self.queue.task_done()
    async def close(self):
        if self.task:
            self.task.cancel(); await asyncio.gather(self.task,return_exceptions=True)

async def shared(pool,t,u,session):
    if not session: return False
    async with scoped(pool,t) as c:
        return bool(await c.fetchval("SELECT 1 FROM inspection_grants WHERE tenant_id=$1 AND owner_id=$2 AND session_id=$3 AND kind='live' AND revoked_at IS NULL AND expires_at>now() LIMIT 1",t,u,session))

class GrantBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    admin_id:UUID
    kind:str
    session_id:UUID|None=None
    resource_id:UUID|None=None
    minutes:int=Field(default=10,ge=1,le=15)

class Heartbeat(BaseModel):
    model_config=ConfigDict(extra='forbid')
    type:str
    active:bool=False
    typing:bool=False
    route:str='chat'

ROUTES={'chat','documents','settings','workspace','admin'}

async def register_session(s,p,sid):
    async with scoped(s.pool,p.tenant) as c:
        inserted=await c.fetchval("INSERT INTO user_sessions(tenant_id,id,owner_id) VALUES($1,$2,$3) ON CONFLICT(tenant_id,id) DO NOTHING RETURNING id",p.tenant,sid,p.user)
        if not inserted:
            owner=await c.fetchval('SELECT owner_id FROM user_sessions WHERE tenant_id=$1 AND id=$2',p.tenant,sid)
            if owner!=p.user: raise HTTPException(403,'Session ownership mismatch')
        else: await audit(c,p.tenant,p.user,'session.started',sid)

async def update_presence(s,p,sid,h):
    if h.route not in ROUTES: raise ValueError('unsupported route')
    # Server caps increments at heartbeat interval + jitter; tab focus/activity is a client assertion.
    async with scoped(s.pool,p.tenant) as c:
        old_route=await c.fetchval('SELECT route FROM user_sessions WHERE tenant_id=$1 AND id=$2 AND owner_id=$3 FOR UPDATE',p.tenant,sid,p.user)
        r=await c.fetchrow('''UPDATE user_sessions SET active_seconds=active_seconds+CASE WHEN $4 THEN LEAST(15,GREATEST(0,extract(epoch FROM now()-last_seen_at)::int)) ELSE 0 END,idle_seconds=idle_seconds+CASE WHEN NOT $4 THEN LEAST(15,GREATEST(0,extract(epoch FROM now()-last_seen_at)::int)) ELSE 0 END,last_seen_at=now(),ended_at=NULL,route=$5 WHERE tenant_id=$1 AND id=$2 AND owner_id=$3 RETURNING active_seconds''',p.tenant,sid,p.user,h.active,h.route)
        if old_route and old_route!=h.route:await audit(c,p.tenant,p.user,'route.changed',sid,{'route':h.route})
        if not r: raise ValueError('invalid session')
    status='ACTIVE_TYPING' if h.active and h.typing else ('ONLINE_ACTIVE' if h.active else 'ONLINE_IDLE')
    now=int(time.time()*1000); key=f'presence:{p.tenant}:session:{sid}'; z=f'presence:{p.tenant}:active_sessions'
    try:
        phase=await asyncio.wait_for(s.redis.get(f'presence:{p.tenant}:activity:{sid}'),.1)
        if phase in (b'GENERATING',b'UPLOADING'):status=phase.decode()
        async with s.redis.pipeline(transaction=True) as pipe:
            pipe.hset(key,mapping={'user_id':str(p.user),'session_id':str(sid),'status':status,'route':h.route,'last_seen_ms':str(now)});pipe.expire(key,30);pipe.zadd(z,{str(sid):now});pipe.zremrangebyscore(z,0,now-30000);await asyncio.wait_for(pipe.execute(),0.3)
    except Exception: pass
    s.telemetry.emit(p.tenant,p.user,'presence',session_id=str(sid),status=status,route=h.route)

async def grant_live(c,p,gid):
    return await c.fetchrow("SELECT * FROM inspection_grants WHERE tenant_id=$1 AND id=$2 AND admin_id=$3 AND kind='live' AND revoked_at IS NULL AND expires_at>now()",p.tenant,gid,p.user)

def mount_telemetry(app):
    r=APIRouter()
    async def principal(req:Request): return await req.app.state.auth.request(req)
    @r.websocket('/ws/telemetry')
    async def telemetry(ws:WebSocket):
        s=ws.app.state;p=await s.auth.socket(ws)
        if not p: return
        sid=None
        try:
            await enroll(s.pool,p)
            hello=await asyncio.wait_for(ws.receive_json(),5);sid=UUID(hello['session_id']);await register_session(s,p,sid)
            while time.time()<p.exp:
                data=await asyncio.wait_for(ws.receive_json(),35)
                if data.get('type')=='draft_share':
                    # A deliberate user action, never automatic keystroke/draft capture.
                    text=data.get('text');
                    if not isinstance(text,str) or len(text)>12000 or not await shared(s.pool,p.tenant,p.user,sid): continue
                    s.telemetry.share(p.tenant,sid,'shared_draft',text=text)
                    continue
                h=Heartbeat.model_validate(data)
                if h.type!='heartbeat': continue
                await update_presence(s,p,sid,h);await ws.send_json({'type':'pong'})
        except Exception: pass
        finally:
            # Do not mark offline on disconnect: another tab/reconnect may still be alive. TTL is authoritative.
            with suppress(Exception): await ws.close()
    @r.post('/v1/telemetry/heartbeat')
    async def heartbeat(h:Heartbeat,session_id:UUID,req:Request,p=Depends(principal)):
        s=req.app.state;await enroll(s.pool,p);await register_session(s,p,session_id);await update_presence(s,p,session_id,h);return {'ok':True}
    @r.post('/v1/inspection/grants')
    async def create_grant(body:GrantBody,req:Request,p=Depends(principal)):
        s=req.app.state
        if body.kind not in ('file','interaction','live'): raise HTTPException(400,'Invalid grant kind')
        async with scoped(s.pool,p.tenant) as c:
            if not await c.fetchval('SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2',p.tenant,body.admin_id): raise HTTPException(404,'Unknown operator')
            table={'file':'user_files','interaction':'interaction_logs','live':'user_sessions'}[body.kind];rid=body.session_id if body.kind=='live' else body.resource_id
            available=" AND deleted_at IS NULL" if body.kind!='live' else ''
            if not rid or not await c.fetchval(f'SELECT 1 FROM {table} WHERE tenant_id=$1 AND owner_id=$2 AND id=$3{available}',p.tenant,p.user,rid): raise HTTPException(404,'Resource not found')
            if (body.kind=='live' and body.resource_id) or (body.kind!='live' and body.session_id): raise HTTPException(400,'Grant must be resource-specific')
            gid=await c.fetchval('INSERT INTO inspection_grants(tenant_id,owner_id,admin_id,session_id,resource_id,kind,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+make_interval(mins=>$7)) RETURNING id',p.tenant,p.user,body.admin_id,body.session_id,body.resource_id,body.kind,body.minutes)
            await audit(c,p.tenant,p.user,'inspection.granted',gid,{'kind':body.kind,'admin_id':str(body.admin_id)})
        return {'grant_id':str(gid),'minutes':body.minutes}
    @r.delete('/v1/inspection/grants/{gid}')
    async def revoke(gid:UUID,req:Request,p=Depends(principal)):
        async with scoped(req.app.state.pool,p.tenant) as c:
            n=await c.execute('UPDATE inspection_grants SET revoked_at=now() WHERE tenant_id=$1 AND id=$2 AND owner_id=$3 AND revoked_at IS NULL',p.tenant,gid,p.user)
            if n!='UPDATE 1': raise HTTPException(404,'Grant not found')
            await audit(c,p.tenant,p.user,'inspection.revoked',gid)
        return {'ok':True}
    @r.websocket('/ws/admin/live')
    async def live(ws:WebSocket):
        s=ws.app.state;p=await s.auth.socket(ws)
        if not p: return
        if not p.admin: await ws.close(1008);return
        pub=None
        try:
            await enroll(s.pool,p)
            req=await asyncio.wait_for(ws.receive_json(),5);purpose=req.get('purpose','').strip();gid=UUID(req['grant_id']) if req.get('grant_id') else None
            if not 8<=len(purpose)<=250: await ws.close(1008);return
            channel=f'telemetry:{p.tenant}:firehose'
            async with scoped(s.pool,p.tenant) as c:
                if gid:
                    g=await grant_live(c,p,gid)
                    if not g: await ws.close(1008);return
                    channel=f"telemetry:{p.tenant}:share:{g['session_id']}"
                    await c.execute('INSERT INTO admin_access_logs(tenant_id,admin_id,target_user_id,resource_id,action,purpose) VALUES($1,$2,$3,$4,$5,$6)',p.tenant,p.user,g['owner_id'],g['session_id'],'live.subscribe',purpose)
                await audit(c,p.tenant,p.user,'admin.live_subscribed',gid,{'mode':'shared' if gid else 'metadata'})
            pub=s.redis.pubsub(ignore_subscribe_messages=True);await pub.subscribe(channel)
            queue=asyncio.Queue(maxsize=64)
            async def reader():
                while time.time()<p.exp:
                    msg=await pub.get_message(timeout=1)
                    if not msg: await asyncio.sleep(.02);continue
                    if queue.full():
                        with suppress(asyncio.QueueEmpty): queue.get_nowait()
                    queue.put_nowait(msg['data'])
            async def sender():
                while time.time()<p.exp:
                    if gid:
                        async with scoped(s.pool,p.tenant) as c:
                            if not await grant_live(c,p,gid): return
                    try: data=await asyncio.wait_for(queue.get(),1)
                    except asyncio.TimeoutError: continue
                    if gid:
                        async with scoped(s.pool,p.tenant) as c:
                            if not await grant_live(c,p,gid): return
                    await asyncio.wait_for(ws.send_text(data.decode() if isinstance(data,bytes) else data),2)
            async def disconnected():
                while True:
                    message=await ws.receive()
                    if message['type']=='websocket.disconnect': return
            tasks=[asyncio.create_task(f()) for f in (reader,sender,disconnected)]
            try: await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            finally:
                for t in tasks:t.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
        except Exception: pass
        finally:
            if pub: await pub.aclose()
            with suppress(Exception): await ws.close()
    @r.get('/v1/admin/presence/online')
    async def online(req:Request,p=Depends(principal)):
        require_admin(p);s=req.app.state;now=int(time.time()*1000);out=[]
        try:
            ids=await asyncio.wait_for(s.redis.zrangebyscore(f'presence:{p.tenant}:active_sessions',now-30000,now,start=0,num=500),.5)
            if ids:
                async with s.redis.pipeline(transaction=False) as pipe:
                    for x in ids: pipe.hgetall(f'presence:{p.tenant}:session:{x.decode()}')
                    vals=await asyncio.wait_for(pipe.execute(),.5)
                out=[{k.decode():v.decode() for k,v in row.items()} for row in vals if row]
            return {'sessions':out,'source':'redis','distinct_users':len({x['user_id'] for x in out}),'truncated':len(ids)==500}
        except Exception:
            async with scoped(s.pool,p.tenant) as c:
                rows=await c.fetch("SELECT id::text session_id,owner_id::text user_id,last_seen_at FROM user_sessions WHERE tenant_id=$1 AND last_seen_at>now()-interval '30 seconds' ORDER BY last_seen_at DESC LIMIT 500",p.tenant)
            return {'sessions':[dict(x,status='UNKNOWN') for x in rows],'source':'postgres','distinct_users':len({x['user_id'] for x in rows}),'truncated':len(rows)==500}
    @r.get('/v1/admin/analytics/activity')
    async def analytics(req:Request,user_id:UUID|None=None,p=Depends(principal)):
        require_admin(p);s=req.app.state
        async with scoped(s.pool,p.tenant) as c:
            counts=await c.fetchrow("SELECT count(DISTINCT owner_id) FILTER(WHERE last_seen_at>now()-interval '1 day') dau,count(DISTINCT owner_id) FILTER(WHERE last_seen_at>now()-interval '7 days') wau,count(DISTINCT owner_id) FILTER(WHERE last_seen_at>now()-interval '30 days') mau,round(avg(active_seconds+idle_seconds)) avg_session_seconds FROM user_sessions WHERE tenant_id=$1 AND ($2::uuid IS NULL OR owner_id=$2)",p.tenant,user_id)
            rows=await c.fetch("SELECT extract(isodow FROM created_at AT TIME ZONE 'UTC')::int dow,extract(hour FROM created_at AT TIME ZONE 'UTC')::int hour,count(*) events FROM platform_audit_events WHERE tenant_id=$1 AND ($2::uuid IS NULL OR actor_id=$2) AND created_at>now()-interval '7 days' AND event_type IN ('chat.accepted','file.uploaded','feedback','session.started') GROUP BY 1,2",p.tenant,user_id)
            usage=await c.fetchrow("SELECT count(*) prompts,coalesce(sum(prompt_tokens+completion_tokens),0) tokens FROM interaction_logs WHERE tenant_id=$1 AND ($2::uuid IS NULL OR owner_id=$2) AND created_at>now()-interval '30 days'",p.tenant,user_id)
            await audit(c,p.tenant,p.user,'admin.analytics',user_id)
        return {'counts':dict(counts),'usage':dict(usage),'heatmap':[dict(x) for x in rows],'timezone':'UTC'}
    app.include_router(r)
