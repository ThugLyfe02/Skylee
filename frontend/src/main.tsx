import React,{useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {API,call,Me} from './api';
import {useTelemetry} from './useTelemetry';
import LiveMonitor from './LiveMonitor';
import SovereignConsole from './SovereignConsole';
import PreferenceEditor from './PreferenceEditor';
import IntelligenceStudio from './IntelligenceStudio';
import FrontierWorkbench,{AnalysisSeed} from './FrontierWorkbench';
import './style.css';

function uploadMime(file:File):string{
 const name=file.name.toLowerCase();
 if(name.endsWith('.stl'))return 'model/stl';
 if(name.endsWith('.xml'))return 'application/vnd.skylee.kicad+xml';
 if(name.endsWith('.csv'))return 'text/csv';
 if(name.endsWith('.md'))return 'text/markdown';
 return file.type||'application/octet-stream';
}
type FileRecord={id:string;filename:string;state:string;size_bytes:number;mime_type:string};
type Turn={id:string;conversation_id:string;parent_id?:string;state:string;model?:string;created_at:string};
type IntelligenceReference={id:string;title:string};
function Chat({token,me,intelligenceIds,onRemoveIntelligence,onClearIntelligence}:{token:string;me:Me;intelligenceIds:string[];onRemoveIntelligence:(id:string)=>void;onClearIntelligence:()=>void}){
  const [prompt,setPrompt]=useState(''),[typing,setTyping]=useState(false),[output,setOutput]=useState(''),[busy,setBusy]=useState(false),[err,setErr]=useState(''),[files,setFiles]=useState<FileRecord[]>([]),[chosen,setChosen]=useState<string[]>([]),[turns,setTurns]=useState<Turn[]>([]),[conversation,setConversation]=useState<string|undefined>(),[parent,setParent]=useState<string|undefined>(),[lastId,setLastId]=useState<string|undefined>(),[structured,setStructured]=useState(false),[external,setExternal]=useState(false),[adminId,setAdminId]=useState(''),[share,setShare]=useState<{id:string;expires:number}|null>(null),[resource,setResource]=useState(''),[kind,setKind]=useState<'file'|'interaction'>('interaction'),[grantNotice,setGrantNotice]=useState('');
  const [evidence,setEvidence]=useState<{status:string;supplied:number;cited:number;unknown_citations:number;conflicting_groups:number}|null>(null),[asOf,setAsOf]=useState(''),[assurance,setAssurance]=useState('standard'),[useMemory,setUseMemory]=useState(false);
  const [axiomAudit,setAxiomAudit]=useState<{passed:boolean;material_findings:number;findings:unknown[];scope:string}|null>(null);
  const [intelligenceReferences,setIntelligenceReferences]=useState<IntelligenceReference[]>([]),[contextLoading,setContextLoading]=useState(false),[contextError,setContextError]=useState('');
  const timer=useRef<ReturnType<typeof setTimeout>|undefined>(),abort=useRef<AbortController|null>(null);
  const telemetry=useTelemetry(token,'chat',typing);
  const refresh=async()=>{try{const [f,t]=await Promise.all([call<{files:FileRecord[]}>(token,'/v1/files'),call<{interactions:Turn[]}>(token,'/v1/interactions')]);setFiles(f.files);setTurns(t.interactions);}catch(e){setErr(String(e));}};
  useEffect(()=>{void refresh();const t=setInterval(refresh,5000);return()=>{clearInterval(t);clearTimeout(timer.current);abort.current?.abort();};},[token]);
  useEffect(()=>{if(!share)return;const t=setTimeout(()=>setShare(null),Math.max(0,share.expires-Date.now()));return()=>clearTimeout(t);},[share]);
  useEffect(()=>{
    const controller=new AbortController();setContextError('');setIntelligenceReferences([]);
    if(!intelligenceIds.length){setContextLoading(false);return()=>controller.abort();}
    setExternal(false);setContextLoading(true);
    void Promise.all(intelligenceIds.map(async id=>{
      const record=await call<{id:string;kind:string;payload:{question?:unknown}}>(token,`/v1/sovereign/records/${id}`,{signal:controller.signal});
      if(record.kind!=='intelligence.analysis')throw Error('Selected record is not a completed intelligence analysis.');
      return {id,title:typeof record.payload.question==='string'?record.payload.question.slice(0,180):'Intelligence analysis'};
    })).then(records=>{if(!controller.signal.aborted)setIntelligenceReferences(records);}).catch(error=>{if(!controller.signal.aborted)setContextError(String(error));}).finally(()=>{if(!controller.signal.aborted)setContextLoading(false);});
    return()=>controller.abort();
  },[token,intelligenceIds]);
  async function send(){if(!prompt.trim()||busy||contextLoading||contextError)return;setBusy(true);setTyping(false);setOutput('');setEvidence(null);setAxiomAudit(null);setErr('');setLastId(undefined);const ctl=new AbortController();abort.current=ctl;let id:string|undefined,cid:string|undefined,complete=false,buffer='';
    try{const res=await fetch(`${API}/v1/chat/completions`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({model:'skylee',messages:[{role:'user',content:prompt}],stream:true,conversation_id:conversation,parent_interaction_id:parent,session_id:telemetry.sessionId,file_ids:chosen,intelligence_record_ids:intelligenceIds,structured,allow_external:intelligenceIds.length?false:external,as_of:asOf||null,assurance,use_memory:useMemory}),signal:ctl.signal,cache:'no-store',referrerPolicy:'no-referrer'});if(!res.ok||!res.body)throw Error(`${res.status} ${await res.text()}`);const reader=res.body.getReader(),decoder=new TextDecoder();while(true){const {done,value}=await reader.read();if(done)break;buffer+=decoder.decode(value,{stream:true});let sep:number;while((sep=buffer.indexOf('\n\n'))>=0){const event=buffer.slice(0,sep);buffer=buffer.slice(sep+2);if(!event.startsWith('data: '))continue;const payload=event.slice(6);if(payload==='[DONE]'){complete=true;continue;}const d=JSON.parse(payload);if(d.type==='skylee.accepted'){id=d.interaction_id;cid=d.conversation_id;setLastId(id);}if(d.type==='skylee.evidence')setEvidence(d.evidence);if(d.type==='skylee.assurance'&&d.report?.final_audit)setAxiomAudit(d.report.final_audit);if(d.error)throw Error(d.error.message);const content=d.choices?.[0]?.delta?.content;if(typeof content==='string')setOutput(o=>o+content);}}if(!complete)throw Error('Stream did not complete.');setConversation(cid);setParent(id);setPrompt('');}
    catch(e){setErr(String(e));}finally{setBusy(false);abort.current=null;void refresh();}}
  async function upload(f:File){try{setErr('');const r=await fetch(`${API}/v1/files?session_id=${telemetry.sessionId}`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':uploadMime(f),'X-Filename':encodeURIComponent(f.name)},body:f,cache:'no-store'});if(!r.ok)throw Error(`${r.status} ${await r.text()}`);await refresh();}catch(e){setErr(String(e));}}
  async function grant(live:boolean){try{setErr('');const r=await call<{grant_id:string;minutes:number}>(token,'/v1/inspection/grants',{method:'POST',body:JSON.stringify(live?{admin_id:adminId,kind:'live',session_id:telemetry.sessionId,minutes:10}:{admin_id:adminId,kind,resource_id:resource,minutes:10})});if(live)setShare({id:r.grant_id,expires:Date.now()+r.minutes*60000});setGrantNotice(`Grant ${r.grant_id} · expires in ${r.minutes} minutes`);}catch(e){setErr(String(e));}}
  return <main className="chatpage"><div className="page-title"><div><p className="eyebrow">SOVEREIGN INTELLIGENCE / WORKSPACE</p><h1>Skylee</h1><p className="muted">Private retrieval · Controlled inference</p></div><span className="status ok">Authenticated</span></div><p className="notice">{me.capture_notice}</p>{share&&<div className="share-banner">Support sharing active. Submitted prompts and generated output may be shared with your chosen operator until {new Date(share.expires).toLocaleTimeString()}. <button onClick={async()=>{try{await call(token,`/v1/inspection/grants/${share.id}`,{method:'DELETE'});setShare(null);}catch(e){setErr(String(e));}}}>Revoke now</button></div>}{err&&<p className="error">{err}</p>}{intelligenceIds.length>0&&<section className="intelligence-context" aria-label="Selected intelligence context"><div className="panel-head"><strong>Intelligence context</strong><button disabled={busy} onClick={onClearIntelligence}>Clear all</button></div>{contextLoading&&<p className="muted" role="status">Checking the analysis and its source permissions…</p>}{contextError&&<p className="error" role="alert">This context is unavailable. Remove it to continue without it. {contextError}</p>}{intelligenceIds.map(id=><div className="intelligence-context-row" key={id}><span>{intelligenceReferences.find(item=>item.id===id)?.title||'Selected analysis'}<small>{id}</small></span><button disabled={busy} onClick={()=>onRemoveIntelligence(id)} aria-label={`Remove analysis ${id}`}>Remove</button></div>)}<p className="muted">This explicit analysis context stays on local inference. The server checks source lineage again for every follow-up.</p></section>}<div className="inline assurance-controls"><label>Answer mode <select value={assurance} onChange={e=>{setAssurance(e.target.value);if(e.target.value!=='standard')setStructured(false);}}><option value="standard">Streaming</option><option value="review">Adversarial review</option><option value="dialectic">Independent alternative + review</option><option value="axiom">AXIOM strict final audit</option></select></label><label><input type="checkbox" checked={useMemory} onChange={e=>setUseMemory(e.target.checked)}/> Recall approved memories</label><small>Review modes validate the full draft before release. Memory requires consent in Sovereign Lab.</small></div>
  <div className="workspace"><aside className="panel"><h3>Artifact vault</h3><label className="upload">Upload file<input type="file" accept=".pdf,.docx,.xlsx,.csv,.txt,.md,.json,.png,.jpg,.jpeg,.wav,.mp3,.stl,.xml" onChange={e=>{const f=e.target.files?.[0];if(f)void upload(f);e.target.value='';}}/></label>{files.map(f=><div className="file-row" key={f.id}><label><input type="checkbox" disabled={f.state!=='ready'} checked={chosen.includes(f.id)} onChange={e=>setChosen(old=>e.target.checked?[...old,f.id]:old.filter(x=>x!==f.id))}/><span>{f.filename}<small className="muted">{f.state} · {Math.round(f.size_bytes/1024)} KB</small></span></label><button title="Delete file" onClick={async()=>{if(!confirm('Remove from your workspace? Retention policy applies.'))return;try{await call(token,`/v1/files/${f.id}`,{method:'DELETE'});setChosen(x=>x.filter(v=>v!==f.id));void refresh();}catch(e){setErr(String(e));}}}>×</button></div>)}<h3 className="section-gap">Branches</h3><button onClick={()=>{setConversation(undefined);setParent(undefined);setOutput('');setEvidence(null);setAxiomAudit(null);setLastId(undefined);onClearIntelligence();}}>New conversation</button>{turns.map(t=><div className="branch" key={t.id}><button disabled={t.state!=='complete'} onClick={async()=>{setConversation(t.conversation_id);setParent(t.id);setLastId(t.id);setEvidence(null);setAxiomAudit(null);try{const r=await call<{response:string}>(token,`/v1/interactions/${t.id}`);setOutput(r.response);}catch(e){setErr(String(e));}}}>{t.id.slice(0,8)} · {t.state}<small>{new Date(t.created_at).toLocaleString()}</small></button></div>)}</aside>
  <section className="panel composer"><div className="panel-head"><h3>Inference workspace</h3><span className="muted">{parent?`Branch ${parent.slice(0,8)}`:'New thread'}</span></div><pre className="response">{output||'Your response will appear here.'}</pre>{axiomAudit&&<details className="notice"><summary>AXIOM final review: {axiomAudit.material_findings} material findings · {axiomAudit.findings.length} total</summary><p>{axiomAudit.scope}</p><pre>{JSON.stringify(axiomAudit.findings,null,2)}</pre></details>}{evidence&&<p className="notice">Evidence: {evidence.status.replaceAll('_',' ')} · {evidence.cited}/{evidence.supplied} supplied sources cited{evidence.unknown_citations>0?` · ${evidence.unknown_citations} unknown citations`:''}{evidence.conflicting_groups>0?` · ${evidence.conflicting_groups} potential conflicting groups`:''}. Citation presence is not proof of correctness.</p>}{lastId&&<div className="inline"><button onClick={async()=>{try{await call(token,`/v1/interactions/${lastId}/feedback`,{method:'POST',body:JSON.stringify({rating:1})});}catch(e){setErr(String(e));}}}>Helpful</button><button onClick={async()=>{try{await call(token,`/v1/interactions/${lastId}/feedback`,{method:'POST',body:JSON.stringify({rating:-1})});}catch(e){setErr(String(e));}}}>Not helpful</button><button onClick={async()=>{try{await navigator.clipboard.writeText(output);await call(token,"/v1/events",{method:"POST",body:JSON.stringify({type:"response.copied",interaction_id:lastId})});}catch(e){setErr(String(e));}}}>Copy</button></div>}{lastId&&!busy&&output&&<PreferenceEditor key={lastId} token={token} interactionId={lastId} initialResponse={output}/>}<textarea value={prompt} onChange={e=>{setPrompt(e.target.value);setTyping(true);clearTimeout(timer.current);timer.current=setTimeout(()=>setTyping(false),2000);}} placeholder="Ask Skylee…" rows={7} maxLength={24000}/><div className="inline"><label><input type="checkbox" checked={structured} disabled={assurance!=='standard'} onChange={e=>setStructured(e.target.checked)}/> Structured answer</label><label><input type="checkbox" checked={external} disabled={intelligenceIds.length>0} onChange={e=>setExternal(e.target.checked)}/> Permit approved external inference (text only)</label></div><div className="inline"><label>Effective date (optional) <input type="date" value={asOf} onChange={e=>setAsOf(e.target.value)}/></label></div><div className="inline"><button disabled={busy||!prompt.trim()||contextLoading||!!contextError} onClick={()=>void send()}>{busy?'Generating…':'Send prompt'}</button>{busy&&<button onClick={()=>abort.current?.abort()}>Stop</button>}{share&&<button onClick={()=>{try{telemetry.shareDraft(prompt);}catch(e){setErr(String(e));}}}>Share current draft snapshot</button>}</div></section></div>
  <section className="panel"><h3>Support & inspection access</h3><p className="muted">Only choose an operator you trust. This grants the named operator time-limited access. Draft snapshots require a separate explicit action.</p><div className="inline"><input value={adminId} onChange={e=>setAdminId(e.target.value)} placeholder="Operator user UUID"/><button disabled={!!share||!adminId} onClick={()=>void grant(true)}>Start 10-minute live share</button></div><div className="inline"><select value={kind} onChange={e=>setKind(e.target.value as 'file'|'interaction')}><option value="interaction">Interaction</option><option value="file">File</option></select><select value={resource} onChange={e=>setResource(e.target.value)}><option value="">Choose resource</option>{(kind==='file'?files:turns).map(x=><option key={x.id} value={x.id}>{x.id.slice(0,8)} · {'filename' in x?x.filename:x.state}</option>)}</select><button disabled={!adminId||!resource} onClick={()=>void grant(false)}>Grant inspection</button></div>{grantNotice&&<p className="muted">{grantNotice}</p>}<small>Your user ID: {me.user_id}</small></section>
  </main>;
}
type Route='chat'|'studio'|'lab'|'frontier'|'discovery'|'horizon'|'admin';
const CONTEXT_UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function routeFromLocation():Route{
  return window.location.pathname==='/admin/inspector'?'admin':window.location.pathname==='/horizon'?'horizon':window.location.pathname==='/discovery'?'discovery':window.location.pathname==='/frontier'?'frontier':window.location.pathname==='/lab'?'lab':window.location.pathname==='/intelligence'?'studio':'chat';
}
function intelligenceFromLocation():string[]{
  if(routeFromLocation()!=='chat')return [];
  return [...new Set(new URLSearchParams(window.location.search).getAll('intelligence_record').filter(id=>CONTEXT_UUID.test(id)).map(id=>id.toLowerCase()))].slice(0,8);
}
function workspacePath(ids:string[]){
  const params=new URLSearchParams();ids.forEach(id=>params.append('intelligence_record',id));
  return ids.length?`/?${params.toString()}`:'/';
}
function App(){
  const [token,setToken]=useState(''),[draft,setDraft]=useState(''),[me,setMe]=useState<Me|null>(null),[error,setError]=useState('');
  const [route,setRoute]=useState<Route>(routeFromLocation);
  const [studioVisited,setStudioVisited]=useState(routeFromLocation()==='studio');
  const [frontierVisited,setFrontierVisited]=useState(routeFromLocation()==='frontier');
  const [discoveryVisited,setDiscoveryVisited]=useState(routeFromLocation()==='discovery');
  const [horizonVisited,setHorizonVisited]=useState(routeFromLocation()==='horizon');
  const [studioSeed,setStudioSeed]=useState<AnalysisSeed|undefined>();
  const [intelligenceIds,setIntelligenceIds]=useState<string[]>(intelligenceFromLocation);
  useEffect(()=>{const handler=()=>{const next=routeFromLocation();setRoute(next);if(next==='studio')setStudioVisited(true);if(next==='frontier')setFrontierVisited(true);if(next==='discovery')setDiscoveryVisited(true);if(next==='horizon')setHorizonVisited(true);setIntelligenceIds(intelligenceFromLocation());};window.addEventListener('popstate',handler);return()=>window.removeEventListener('popstate',handler);},[]);
  function openView(next:Route){
    setRoute(next);if(next==='studio')setStudioVisited(true);if(next==='frontier')setFrontierVisited(true);if(next==='discovery')setDiscoveryVisited(true);if(next==='horizon')setHorizonVisited(true);
    history.replaceState({},'',next==='chat'?workspacePath(intelligenceIds):next==='studio'?'/intelligence':next==='lab'?'/lab':next==='frontier'?'/frontier':next==='discovery'?'/discovery':next==='horizon'?'/horizon':'/admin/inspector');
  }
  function changeContext(ids:string[]){
    const safe=[...new Set(ids.filter(id=>CONTEXT_UUID.test(id)).map(id=>id.toLowerCase()))].slice(0,8);
    setIntelligenceIds(safe);history.replaceState({},'',workspacePath(safe));
  }
  function continueAnalysis(recordId:string){
    if(!CONTEXT_UUID.test(recordId))return;
    changeContext([recordId]);setRoute('chat');
  }
  async function signIn(e:React.FormEvent){
    e.preventDefault();
    try{setError('');const p=await call<Me>(draft.trim(),'/v1/me');setToken(draft.trim());setDraft('');setMe(p);if(!p.admin&&route==='admin')openView('chat');}
    catch(e){setError(String(e));}
  }
  function signOut(){
    setMe(null);setToken('');setDraft('');setIntelligenceIds([]);setError('');setStudioVisited(route==='studio');setStudioSeed(undefined);setFrontierVisited(route==='frontier');setDiscoveryVisited(route==='discovery');setHorizonVisited(route==='horizon');
    history.replaceState({},'',window.location.pathname);
  }
  if(!me)return <main className="login"><section className="panel"><p className="eyebrow">SKYLEE / TRUST BOUNDARY</p><h1>Operator & workspace access</h1><p className="muted">Enter a short-lived bearer credential from your identity provider or local development CLI. Credentials remain in page memory.</p><form onSubmit={signIn}><input type="password" autoComplete="off" value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Bearer token" required/><button>Authenticate</button></form>{error&&<p className="error">{error}</p>}</section></main>;
  return <><nav aria-label="Primary navigation"><strong>SKYLEE<span> / 01</span></strong><div>
    <button aria-current={route==='chat'?'page':undefined} onClick={()=>openView('chat')}>Workspace</button>
    <button aria-current={route==='studio'?'page':undefined} onClick={()=>openView('studio')}>Intelligence Studio</button>
    <button aria-current={route==='horizon'?'page':undefined} onClick={()=>openView('horizon')}>Horizon Workbench</button>
    <button aria-current={route==='discovery'?'page':undefined} onClick={()=>openView('discovery')}>Discovery Studio</button>
    <button aria-current={route==='frontier'?'page':undefined} onClick={()=>openView('frontier')}>Frontier Workbench</button>
    <button aria-current={route==='lab'?'page':undefined} onClick={()=>openView('lab')}>Sovereign Lab</button>
    {me.admin&&<button aria-current={route==='admin'?'page':undefined} onClick={()=>openView('admin')}>Mission Control</button>}
    <button onClick={signOut}>Sign out</button>
  </div></nav>{studioVisited&&<div hidden={route!=='studio'}><IntelligenceStudio token={token} active={route==='studio'} seed={studioSeed} onContinue={continueAnalysis} onOpenLab={()=>openView('lab')} onOpenWorkspace={()=>openView('chat')}/></div>}{frontierVisited&&<div hidden={route!=='frontier'}><FrontierWorkbench token={token} active={route==='frontier'} onAnalyze={seed=>{setStudioSeed(seed);openView('studio');}} onOpenLab={()=>openView('lab')}/></div>}{discoveryVisited&&<div hidden={route!=='discovery'}><FrontierWorkbench profile="discovery" token={token} active={route==='discovery'} onAnalyze={seed=>{setStudioSeed(seed);openView('studio');}} onOpenLab={()=>openView('lab')}/></div>}{horizonVisited&&<div hidden={route!=='horizon'}><FrontierWorkbench profile="horizon" token={token} active={route==='horizon'} onAnalyze={seed=>{setStudioSeed(seed);openView('studio');}} onOpenLab={()=>openView('lab')}/></div>}{route==='studio'||route==='frontier'||route==='discovery'||route==='horizon'?null:route==='lab'?<SovereignConsole token={token}/>:route==='admin'&&me.admin?<LiveMonitor token={token}/>:<Chat token={token} me={me} intelligenceIds={intelligenceIds} onRemoveIntelligence={id=>changeContext(intelligenceIds.filter(value=>value!==id))} onClearIntelligence={()=>changeContext([])}/>}</>;
}
createRoot(document.getElementById('root')!).render(<App/>);
