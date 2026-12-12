import React,{useState} from 'react';
import {call} from './api';

export default function PreferenceEditor({token,interactionId,initialResponse}:{token:string;interactionId:string;initialResponse:string}){
 const [chosen,setChosen]=useState(initialResponse),[reason,setReason]=useState(''),[ack,setAck]=useState(false),[status,setStatus]=useState(''),[busy,setBusy]=useState(false);
 async function submit(){setBusy(true);setStatus('');try{
   const source=await call<{request:{messages:{content:string}[]};response:string;state:string}>(token,`/v1/interactions/${interactionId}`);
   if(source.state!=='complete')throw Error('Only a completed interaction can become a preference.');
   await call(token,'/v1/sovereign/consents/training',{method:'PUT',body:JSON.stringify({enabled:true,acknowledged:true})});
   const result=await call<{task_id:string}>(token,'/v1/sovereign/tasks',{method:'POST',body:JSON.stringify({operation:'learning.preference',idempotency_key:crypto.randomUUID(),payload:{source_id:interactionId,prompt:source.request.messages[0].content,rejected:source.response,chosen,reason,explicitly_submitted:true,training_use_acknowledged:true}})});
   setStatus(`Preference queued: ${result.task_id}. Inspect it in Sovereign Lab. This is a preference label, not a correctness certificate.`);
 }catch(e){setStatus(String(e));}finally{setBusy(false);}}
 return <details className="preference-editor"><summary>Teach Skylee with an explicit edit</summary><p className="muted">Edit this answer and submit the preferred version to your private learning dataset. Typing here sends nothing until you submit.</p><textarea aria-label="Preferred response" value={chosen} onChange={e=>setChosen(e.target.value)} maxLength={32000} rows={7}/><input aria-label="Reason for preference" value={reason} onChange={e=>setReason(e.target.value)} maxLength={2000} placeholder="Why is this version better?"/><label><input type="checkbox" checked={ack} onChange={e=>setAck(e.target.checked)}/> Enable private preference training and submit this edit.</label><button disabled={!ack||busy||!chosen.trim()||chosen.trim()===initialResponse.trim()||chosen.length>32000||initialResponse.length>32000} onClick={()=>void submit()}>{busy?'Submitting…':'Submit preferred version'}</button>{status&&<p role="status" className="muted">{status}</p>}</details>;
}
