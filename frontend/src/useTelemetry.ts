import {useEffect,useRef,useMemo,useCallback} from 'react';
import {API,WS} from './api';

/** Operational presence only. No input values, key codes, DOM captures, or full URLs are collected. */
export function useTelemetry(token:string,route:string,typing:boolean){
  const sessionId=useMemo(()=>crypto.randomUUID(),[token]);
  const socket=useRef<WebSocket|null>(null), current=useRef({route,typing}), last=useRef(Date.now());
  current.current={route,typing};
  useEffect(()=>{
    if(!token)return;
    let stopped=false, retry:ReturnType<typeof setTimeout>|undefined, heartbeat:ReturnType<typeof setInterval>|undefined, attempts=0;
    let busy=false;
    const payload=()=>({type:'heartbeat',active:document.visibilityState==='visible'&&document.hasFocus()&&Date.now()-last.current<60000,typing:current.current.typing,route:current.current.route});
    const pulse=async()=>{
      if(stopped)return;
      if(socket.current?.readyState===WebSocket.OPEN){socket.current.send(JSON.stringify(payload()));return;}
      if(busy)return;busy=true;
      try{await fetch(`${API}/v1/telemetry/heartbeat?session_id=${sessionId}`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify(payload()),keepalive:true,signal:AbortSignal.timeout(4000)});}catch{}finally{busy=false;}
    };
    const activity=()=>{last.current=Date.now();};
    const visibility=()=>{void pulse();};
    const connect=()=>{
      if(stopped)return;
      const ws=new WebSocket(`${WS}/ws/telemetry`);socket.current=ws;
      ws.onopen=()=>{attempts=0;ws.send(JSON.stringify({token}));ws.send(JSON.stringify({session_id:sessionId}));void pulse();};
      ws.onclose=()=>{if(socket.current===ws)socket.current=null;if(!stopped)retry=setTimeout(connect,Math.min(30000,1000*2**Math.min(attempts++,5))*(.8+Math.random()*.4));};
      ws.onerror=()=>ws.close();
    };
    for(const k of ['pointerdown','pointermove','keydown','focus'])window.addEventListener(k,activity,{passive:true});
    document.addEventListener('visibilitychange',visibility);window.addEventListener('blur',visibility);
    connect();heartbeat=setInterval(()=>void pulse(),10000);
    return()=>{stopped=true;clearTimeout(retry);clearInterval(heartbeat);socket.current?.close();socket.current=null;for(const k of ['pointerdown','pointermove','keydown','focus'])window.removeEventListener(k,activity);document.removeEventListener('visibilitychange',visibility);window.removeEventListener('blur',visibility);};
  },[token,sessionId]);
  // Draft sharing is an explicit action, distinct from automatic presence telemetry.
  const shareDraft=useCallback((text:string)=>{if(socket.current?.readyState!==WebSocket.OPEN)throw Error('Support connection unavailable');socket.current.send(JSON.stringify({type:'draft_share',text:text.slice(0,12000)}));},[]);
  return {sessionId,shareDraft};
}
