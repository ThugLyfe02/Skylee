from dataclasses import dataclass
from uuid import UUID
import asyncio, ipaddress
import jwt
from fastapi import HTTPException, Request, WebSocket

@dataclass(frozen=True)
class Principal:
    tenant: UUID
    user: UUID
    admin: bool
    exp: int

class Auth:
    def __init__(self,s):
        self.s=s
        self.jwks=jwt.PyJWKClient(s.jwks,timeout=5) if s.mode=='production' else None
    async def verify(self, token, ip):
        try:
            if self.jwks:
                key=await asyncio.to_thread(self.jwks.get_signing_key_from_jwt,token)
                x=jwt.decode(token,key.key,algorithms=['RS256','ES256'],issuer=self.s.issuer,audience=self.s.audience,options={'require':['exp','sub','iat','tenant_id']})
                strong=x.get('acr')==self.s.admin_acr
            else:
                x=jwt.decode(token,self.s.dev_jwt,algorithms=['HS256'],issuer='skylee-local',audience='skylee',options={'require':['exp','sub','iat','tenant_id']})
                strong=True # Local-only CLI identity; not MFA.
            allowed=not self.s.admin_cidrs or any(ipaddress.ip_address(ip) in ipaddress.ip_network(n,strict=False) for n in self.s.admin_cidrs)
            return Principal(UUID(x['tenant_id']),UUID(x['sub']),x.get('role')=='super_admin' and strong and allowed,int(x['exp']))
        except (jwt.PyJWTError,ValueError,KeyError,TypeError): raise HTTPException(401,'Invalid credentials') from None
    async def request(self,r:Request):
        scheme,_,token=r.headers.get('authorization','').partition(' ')
        if scheme.lower()!='bearer' or not token: raise HTTPException(401,'Bearer token required')
        return await self.verify(token,r.client.host if r.client else '')
    async def socket(self,ws:WebSocket):
        if ws.headers.get('origin') not in self.s.origins: await ws.close(1008); return None
        await ws.accept()
        try:
            first=await asyncio.wait_for(ws.receive_json(),5)
            p=await self.verify(first['token'],ws.client.host if ws.client else '')
            return p
        except Exception:
            await ws.close(1008); return None

def require_admin(p):
    if not p.admin: raise HTTPException(403,'Privileged authentication required')
