export const API = (import.meta.env.VITE_API_BASE as string | undefined) || 'http://localhost:8000';
export const WS = API.replace(/^http/, 'ws');
export async function call<T>(token:string,path:string,init:RequestInit={}):Promise<T>{
  const headers=new Headers(init.headers); headers.set('Authorization',`Bearer ${token}`);
  if(init.body && typeof init.body==='string') headers.set('Content-Type','application/json');
  const res=await fetch(`${API}${path}`,{...init,headers,cache:'no-store',referrerPolicy:'no-referrer'});
  if(!res.ok){const detail=await res.json().catch(()=>({detail:res.statusText}));throw Error(`${res.status} ${JSON.stringify(detail.detail||detail).slice(0,1200)}`);}
  return res.json() as Promise<T>;
}
export type Me={user_id:string;tenant_id:string;admin:boolean;capture_notice:string};
export type Event={type:string;ts:number;user_id?:string;session_id?:string;interaction_id?:string;status?:string;route?:string;text?:string;seq?:number;chars?:number;state?:string;[k:string]:unknown};
export type Session={session_id:string;user_id:string;status:string;route?:string;last_seen_ms?:string};
export type Grant={id:string;owner_id:string;session_id?:string;resource_id?:string;kind:'live'|'file'|'interaction';expires_at:string};
