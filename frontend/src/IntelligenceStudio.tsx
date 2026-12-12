import React, {useEffect, useMemo, useRef, useState} from 'react';
import {call} from './api';
import {useTelemetry} from './useTelemetry';
import type {AnalysisSeed} from './FrontierWorkbench';
import {COMPUTATION_SCOPES as DISCOVERY_SCOPES} from './DiscoveryCapabilities';
import {HORIZON_COMPUTATION_SCOPES} from './HorizonCapabilities';
const COMPUTATION_SCOPES={...DISCOVERY_SCOPES,...HORIZON_COMPUTATION_SCOPES};

type FileRecord = {id:string; filename:string; state:string; size_bytes:number; mime_type:string};
type Consent = {scope:string; enabled:boolean; revision:number};
type Operation = {operation:string; input_schema:Record<string,unknown>};
type Assurance = 'direct'|'review'|'dialectic'|'axiom';
type TaskState = 'queued'|'running'|'complete'|'failed'|'cancelled';
type EvidenceItem = {
  id:string; source_id:string; kind:string; citation:string; text:string;
  authority:string; locator:unknown; relevance?:number;
};
type AnalysisResult = {
  record_id:string; question?:string; answer:string; assurance:Assurance;
  plan?:Record<string,unknown>;
  evidence?:{items:EvidenceItem[]; citations?:string[]; source_ids?:string[]; stats?:Record<string,unknown>; context_json?:string};
  stages?:{name:string; status:string; latency_ms?:number}[];
  verification?:Record<string,unknown>;
  computations?:Record<string,unknown>;
  personal_preferences?:Record<string,unknown>;
  assumptions?:string[];
  model_usage?:Record<string,unknown>;
  review?:Record<string,unknown>;
};
type Task = {id:string; operation:string; state:TaskState; created_at:string; finished_at?:string; error_code?:string; result?:AnalysisResult; diagnostics?:{controller_version?:string;stages?:{name:string;status:string;latency_ms?:number}[];failure_category?:string}};
type Props = {token:string; active:boolean; seed?:AnalysisSeed; onContinue:(recordId:string)=>void; onOpenLab:()=>void; onOpenWorkspace:()=>void};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ACTIVE = new Set<TaskState>(['queued','running']);
const MODES:{value:Assurance; label:string; description:string; mark:string}[] = [
  {value:'direct',label:'Direct analysis',description:'One synthesis from selected evidence.',mark:'01'},
  {value:'review',label:'Adversarial review',description:'Draft, critique, then synthesis.',mark:'02'},
  {value:'dialectic',label:'Competing analysis',description:'An alternative branch joins the review.',mark:'03'},
  {value:'axiom',label:'AXIOM strict review',description:'Competing proposals and an anchored final audit. Material findings block publication.',mark:'04'},
];
const FORMAL_EXAMPLE = {
  variables:['debt','equity'],
  constraints:[
    {id:'capital_required',left:{op:'add',args:[{op:'var',name:'debt'},{op:'var',name:'equity'}]},relation:'eq',right:{op:'const',value:'100'}},
    {id:'debt_ceiling',left:{op:'var',name:'debt'},relation:'le',right:{op:'const',value:'60'}},
    {id:'equity_ceiling',left:{op:'var',name:'equity'},relation:'le',right:{op:'const',value:'30'}},
  ],
  check_z3:false,
};

function formatBytes(size:number){
  return size>=1048576?`${(size/1048576).toFixed(1)} MB`:`${Math.max(1,Math.round(size/1024))} KB`;
}
function duration(ms:unknown){
  if(typeof ms!=='number'||!Number.isFinite(ms)||ms<0)return 'Not reported';
  return ms<1000?`${Math.round(ms)} ms`:`${(ms/1000).toFixed(2)} s`;
}
function json(value:unknown){return JSON.stringify(value,null,2);}
function parseObject(value:string,label:string):Record<string,unknown>|undefined{
  if(!value.trim())return undefined;
  if(new TextEncoder().encode(value).length>262144)throw Error(`${label} exceeds the 256 KB editor limit.`);
  let parsed:unknown;
  try{parsed=JSON.parse(value);}catch{throw Error(`${label} must contain valid JSON.`);}
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw Error(`${label} must be a JSON object.`);
  function inspect(item:unknown,depth=0){
    if(depth>32)throw Error(`${label} exceeds the editor nesting limit.`);
    if(typeof item==='number'&&!Number.isFinite(item))throw Error(`${label} contains a non-finite number.`);
    if(item&&typeof item==='object')for(const [key,child] of Object.entries(item)){
      if(['__proto__','prototype','constructor'].includes(key))throw Error(`${label} contains an unsupported field.`);
      inspect(child,depth+1);
    }
  }
  inspect(parsed);
  return parsed as Record<string,unknown>;
}
function download(task:Task){
  const url=URL.createObjectURL(new Blob([json(task)],{type:'application/json'}));
  const anchor=document.createElement('a');
  anchor.href=url;anchor.download=`skylee-analysis-${task.id}.json`;
  document.body.appendChild(anchor);anchor.click();anchor.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function JsonDetails({title,value}:{title:string;value:unknown}){
  if(value===undefined||value===null)return null;
  return <details className="studio-json"><summary>{title}</summary><pre>{json(value)}</pre></details>;
}

export default function IntelligenceStudio({token,active,seed,onContinue,onOpenLab,onOpenWorkspace}:Props){
  const [question,setQuestion]=useState('');
  const [files,setFiles]=useState<FileRecord[]>([]);
  const [selectedFiles,setSelectedFiles]=useState<string[]>([]);
  const [recordText,setRecordText]=useState('');
  const [proofRecords,setProofRecords]=useState('');
  const [causalRecords,setCausalRecords]=useState('');
  const [twinProfile,setTwinProfile]=useState('');
  const [computationRecords,setComputationRecords]=useState<{record_id:string;family:string}[]>([]);
  const [computationId,setComputationId]=useState(''),[computationFamily,setComputationFamily]=useState('geometry');
  const [fileFilter,setFileFilter]=useState('');
  const [consents,setConsents]=useState<Consent[]>([]);
  const [operation,setOperation]=useState<Operation|null>(null);
  const [assurance,setAssurance]=useState<Assurance>('axiom');
  const [includeMemory,setIncludeMemory]=useState(false);
  const [includeCorrections,setIncludeCorrections]=useState(false);
  const [domain,setDomain]=useState('general');
  const [maxTokens,setMaxTokens]=useState(1536);
  const [maxContext,setMaxContext]=useState(12000);
  const [formal,setFormal]=useState('');
  const [simulation,setSimulation]=useState('');
  const [task,setTask]=useState<Task|null>(null);
  const [tasks,setTasks]=useState<Task[]>([]);
  const [tab,setTab]=useState<'answer'|'evidence'|'execution'>('answer');
  const [loading,setLoading]=useState(true);
  const [refreshing,setRefreshing]=useState(false);
  const [submitting,setSubmitting]=useState(false);
  const [cancelling,setCancelling]=useState(false);
  const [error,setError]=useState('');
  const [pollError,setPollError]=useState('');
  const [readError,setReadError]=useState('');
  const [notice,setNotice]=useState('');
  const [viewing,setViewing]=useState(false);
  const mounted=useRef(true);
  const readAbort=useRef<AbortController|null>(null);
  const submitAbort=useRef<AbortController|null>(null);
  const lastAdmission=useRef<{body:string;key:string}|null>(null);
  useEffect(()=>{
    if(!seed||!UUID.test(seed.id))return;
    const append=(old:string)=>[...new Set([...old.split(/[\s,]+/).filter(Boolean),seed.id])].join('\n');
    if(seed.role==='proof')setProofRecords(append);
    else if(seed.role==='causal')setCausalRecords(append);
    else if(seed.role==='twin')setTwinProfile(seed.id);
    else if(seed.role==='computation'&&seed.family&&Object.hasOwn(COMPUTATION_SCOPES,seed.family))setComputationRecords(old=>[...old.filter(x=>x.record_id!==seed.id),{record_id:seed.id,family:seed.family!}]);
    else setRecordText(append);
    setNotice('Added the selected frontier result. Review its role and ask your analysis question.');
  },[seed?.nonce]);
  useTelemetry(active?token:'','workspace',false);

  const memoryAllowed=consents.some(x=>x.scope==='memory'&&x.enabled);
  const simulationAllowed=consents.some(x=>x.scope==='simulation'&&x.enabled);
  const currentFiles=useMemo(()=>new Map(files.map(f=>[f.id,f])),[files]);
  const visibleFiles=useMemo(()=>files.filter(f=>f.filename.toLocaleLowerCase().includes(fileFilter.toLocaleLowerCase())),[files,fileFilter]);
  const result=task?.state==='complete'&&!readError?task.result:undefined;
  const evidenceItems=Array.isArray(result?.evidence?.items)?result.evidence.items:[];
  const running=!!task&&ACTIVE.has(task.state);
  const computationBlocked=computationRecords.some(x=>COMPUTATION_SCOPES[x.family]&&!consents.some(c=>c.scope===COMPUTATION_SCOPES[x.family]&&c.enabled));
  const optionalBlocked=(includeMemory||includeCorrections||!!proofRecords.trim()||!!twinProfile.trim())&&!memoryAllowed||!!(simulation.trim()||causalRecords.trim())&&!simulationAllowed||computationBlocked||computationRecords.length>4;

  async function refresh(signal?:AbortSignal){
    const [f,c,t]=await Promise.all([
      call<{files:FileRecord[]}>(token,'/v1/files',{signal}),
      call<{consents:Consent[]}>(token,'/v1/sovereign/consents',{signal}),
      call<{tasks:Task[]}>(token,'/v1/sovereign/tasks',{signal}),
    ]);
    if(mounted.current&&!signal?.aborted){
      setFiles(f.files);setConsents(c.consents);setTasks(t.tasks.filter(x=>x.operation==='intelligence.analyze'));
    }
  }
  useEffect(()=>{
    mounted.current=true;
    const controller=new AbortController();
    void (async()=>{
      try{
        const [catalog]=await Promise.all([
          call<{operations:Operation[]}>(token,'/v1/sovereign/capabilities',{signal:controller.signal}),
          refresh(controller.signal),
        ]);
        if(!controller.signal.aborted)setOperation(catalog.operations.find(x=>x.operation==='intelligence.analyze')||null);
      }catch(e){if(!controller.signal.aborted)setError(String(e));}
      finally{if(!controller.signal.aborted)setLoading(false);}
    })();
    return()=>{mounted.current=false;controller.abort();readAbort.current?.abort();submitAbort.current?.abort();};
  },[token]);

  useEffect(()=>{
    if(!active||loading)return;
    const controller=new AbortController();
    void refresh(controller.signal).catch(error=>{if(!controller.signal.aborted)setError(String(error));});
    return()=>controller.abort();
  },[active,token]);

  useEffect(()=>{
    if(!active||!task||!ACTIVE.has(task.state))return;
    const controller=new AbortController();
    let timer:ReturnType<typeof setTimeout>|undefined;
    let failures=0;
    const id=task.id;
    const poll=async()=>{
      try{
        const latest=await call<Task>(token,`/v1/sovereign/tasks/${id}`,{signal:controller.signal});
        if(controller.signal.aborted)return;
        setTask(current=>current?.id===id&&current.state!=='cancelled'?latest:current);setPollError('');setReadError('');failures=0;
        if(!ACTIVE.has(latest.state)){void refresh(controller.signal).catch(()=>{});return;}
      }catch(e){
        if(controller.signal.aborted)return;
        failures++;
        setPollError(`Status connection unavailable. The durable job may still be running. ${String(e)}`);
      }
      if(!controller.signal.aborted)timer=setTimeout(poll,Math.min(12000,1500*2**Math.min(failures,3)));
    };
    timer=setTimeout(poll,1000);
    return()=>{controller.abort();clearTimeout(timer);};
  },[active,task?.id,task?.state,token]);

  async function refreshView(){
    setRefreshing(true);setError('');
    try{
      const [catalog]=await Promise.all([call<{operations:Operation[]}>(token,'/v1/sovereign/capabilities'),refresh()]);
      if(mounted.current)setOperation(catalog.operations.find(item=>item.operation==='intelligence.analyze')||null);
    }catch(e){if(mounted.current)setError(String(e));}
    finally{if(mounted.current)setRefreshing(false);}
  }
  async function inspect(id:string){
    readAbort.current?.abort();
    const controller=new AbortController();readAbort.current=controller;
    setViewing(true);setReadError('');setPollError('');setTask(null);
    try{
      const latest=await call<Task>(token,`/v1/sovereign/tasks/${id}`,{signal:controller.signal});
      if(!controller.signal.aborted){setTask(latest);setTab('answer');}
    }catch(e){if(!controller.signal.aborted)setReadError(String(e));}
    finally{if(!controller.signal.aborted)setViewing(false);}
  }
  async function submit(event:React.FormEvent){
    event.preventDefault();
    if(submitting||loading)return;
    setError('');setNotice('');
    try{
      if(!operation)throw Error('The intelligence.analyze operation is unavailable on this server.');
      if(!question.trim())throw Error('Enter the question you want to investigate.');
      if(!/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(domain))throw Error('Domain must start with a lowercase letter or digit and contain at most 64 lowercase letters, digits, dots, underscores or hyphens.');
      const recordIds=recordText.split(/[\s,]+/).filter(Boolean);
      const proofIds=proofRecords.split(/[\s,]+/).filter(Boolean);
      const causalIds=causalRecords.split(/[\s,]+/).filter(Boolean);
      if(proofIds.length>2||causalIds.length>2||[...proofIds,...causalIds,...(twinProfile.trim()?[twinProfile.trim()]:[])].some(id=>!UUID.test(id)))throw Error('Supply at most two proof records, two causal records and one approved utility profile, each a valid UUID.');
      if(recordIds.some(id=>!UUID.test(id)))throw Error('Every additional source record must be a valid UUID.');
      const sources=[...new Set([...selectedFiles,...recordIds].map(id=>id.toLowerCase()))].sort();
      if(sources.length>16)throw Error('Select at most 16 combined files and intelligence records.');
      if(selectedFiles.some(id=>currentFiles.get(id)?.state!=='ready'))throw Error('A selected file is no longer ready. Refresh and update the selection.');
      if((includeMemory||includeCorrections||proofIds.length||twinProfile.trim())&&!memoryAllowed)throw Error('Enable memory consent in Sovereign Lab before using memory, proof or personal preference records.');
      const formalProblem=parseObject(formal,'Formal problem');
      const simulationSpec=parseObject(simulation,'Simulation specification');
      if((simulationSpec||causalIds.length)&&!simulationAllowed)throw Error('Enable simulation consent in Sovereign Lab before running or replaying a scenario.');
      if(computationRecords.length>4||computationRecords.some(x=>!UUID.test(x.record_id)||!Object.hasOwn(COMPUTATION_SCOPES,x.family)))throw Error('Use at most four valid replayable computations.');
      if(computationBlocked)throw Error('Enable the displayed processing consent before replaying selected discovery results.');
      readAbort.current?.abort();setViewing(false);
      const payload={question,source_ids:sources,assurance,include_memory:includeMemory,include_corrections:includeCorrections,domain,max_tokens:maxTokens,max_context_units:maxContext,
        proof_record_ids:proofIds,causal_record_ids:causalIds,computation_records:computationRecords,...(twinProfile.trim()?{twin_profile_id:twinProfile.trim()}:{}),
        ...(formalProblem?{formal_problem:formalProblem}:{}),...(simulationSpec?{simulation:simulationSpec}:{})};
      const body=JSON.stringify(payload);
      if(lastAdmission.current?.body!==body)lastAdmission.current={body,key:crypto.randomUUID()};
      const idempotencyKey=lastAdmission.current.key;
      const controller=new AbortController();submitAbort.current=controller;
      setSubmitting(true);
      const accepted=await call<{task_id:string;state:TaskState;replayed:boolean}>(token,'/v1/sovereign/tasks',{
        method:'POST',body:JSON.stringify({operation:'intelligence.analyze',idempotency_key:idempotencyKey,payload}),signal:controller.signal,
      });
      if(controller.signal.aborted||!mounted.current)return;
      lastAdmission.current=null;
      setNotice(accepted.replayed?'Recovered the existing request using its idempotency key.':'Analysis accepted. Your input and result are retained in your encrypted vault.');
      setTask({id:accepted.task_id,operation:'intelligence.analyze',state:accepted.state,created_at:''});
      setReadError('');setPollError('');setTab('answer');
      // A replay can already be terminal; read the authoritative result immediately.
      const latest=await call<Task>(token,`/v1/sovereign/tasks/${accepted.task_id}`,{signal:controller.signal});
      if(!controller.signal.aborted&&mounted.current)setTask(latest);
      await refresh(controller.signal);
    }catch(e){if(mounted.current&&!(e instanceof DOMException&&e.name==='AbortError'))setError(String(e));}
    finally{if(mounted.current)setSubmitting(false);submitAbort.current=null;}
  }
  async function cancel(){
    if(!task||cancelling)return;
    const id=task.id;setCancelling(true);setError('');
    try{
      await call(token,`/v1/sovereign/tasks/${id}`,{method:'DELETE'});
      if(!mounted.current)return;
      setTask(current=>current?.id===id?{...current,state:'cancelled',result:undefined,error_code:'owner_cancelled'}:current);
      setNotice('Publication cancelled. Running isolated work may continue until its deadline.');
      await refresh();
    }catch(e){if(mounted.current)setError(String(e));}
    finally{if(mounted.current)setCancelling(false);}
  }

  return <main className="intelligence-page">
    <header className="studio-heading">
      <div><p className="eyebrow">SKYLEE / INTELLIGENCE STUDIO</p><h1>From evidence to an answer.</h1><p className="studio-subtitle">Bring retrieval, memory, computation and review into one inspectable analysis.</p></div>
      <span className="studio-boundary"><span aria-hidden="true"/> LOCAL INFERENCE</span>
    </header>
    <div className="studio-principles" aria-label="Analysis properties"><span><b>01</b> Select your sources</span><span><b>02</b> Choose the depth</span><span><b>03</b> Inspect the result</span></div>
    {error&&<div className="studio-error" role="alert">{error}</div>}
    {notice&&<p className="lab-notice" role="status">{notice}</p>}
    {!loading&&!operation&&<div className="studio-error" role="alert">This server has not registered <code>intelligence.analyze</code>. Update the backend before submitting an analysis.</div>}

    <div className="intelligence-layout">
      <form className="studio-compose panel" onSubmit={event=>void submit(event)}>
        <div className="studio-section-title"><div><p className="eyebrow">INVESTIGATION</p><h2>What needs to be understood?</h2></div><span className="studio-step">01</span></div>
        <label className="sr-only" htmlFor="analysis-question">Analysis question</label>
        <textarea id="analysis-question" className="studio-question" value={question} onChange={e=>setQuestion(e.target.value)} rows={5} maxLength={16000} placeholder="Describe the decision, inconsistency or failure mode you want to investigate." required disabled={submitting}/>
        <div className="studio-field-meta"><span>Question and submitted sources remain in your encrypted vault.</span><span>{question.length.toLocaleString()} / 16,000</span></div>

        <fieldset className="studio-fieldset"><legend>Analysis depth</legend><div className="studio-mode-grid">{MODES.map(mode=><label className={`studio-mode ${assurance===mode.value?'selected':''}`} key={mode.value}>
          <input type="radio" name="analysis-mode" value={mode.value} checked={assurance===mode.value} onChange={()=>setAssurance(mode.value)} disabled={submitting}/><span className="studio-mode-number">{mode.mark}</span><strong>{mode.label}</strong><span>{mode.description}</span>
        </label>)}</div><p className="muted">Reviewed modes release the result after their review completes. Agreement between models is not proof of correctness.</p></fieldset>

        <section className="studio-sources" aria-labelledby="studio-sources-title">
          <div className="studio-section-title"><div><p className="eyebrow">EVIDENCE SCOPE</p><h2 id="studio-sources-title">Your source material</h2></div>{selectedFiles.length>0?<button type="button" className="studio-count" onClick={()=>setSelectedFiles([])} disabled={submitting}>{selectedFiles.length} selected · clear</button>:<span className="studio-count">0 selected</span>}</div>
          <div className="studio-source-toolbar"><input aria-label="Filter your files" value={fileFilter} onChange={e=>setFileFilter(e.target.value)} placeholder="Filter files by name"/><button type="button" onClick={()=>void refreshView()} disabled={loading||refreshing}>{refreshing?'Refreshing…':'Refresh'}</button></div>
          <div className="studio-file-list" aria-busy={loading}>
            {loading?<p className="studio-empty-small" role="status">Loading your authorized sources…</p>:files.length===0?<div className="studio-empty-small"><p>Your vault has no files yet. You can run a question-only analysis or upload source material first.</p><button type="button" onClick={onOpenWorkspace}>Open artifact vault</button></div>:visibleFiles.length===0?<p className="studio-empty-small">No files match this filter.</p>:visibleFiles.map(file=><label className={`studio-file ${selectedFiles.includes(file.id)?'selected':''}`} key={file.id}>
              <input type="checkbox" disabled={submitting||!selectedFiles.includes(file.id)&&(file.state!=='ready'||selectedFiles.length>=16)} checked={selectedFiles.includes(file.id)} onChange={e=>setSelectedFiles(old=>e.target.checked?[...old,file.id]:old.filter(id=>id!==file.id))}/>
              <span className="studio-file-glyph" aria-hidden="true">{file.mime_type==='application/pdf'?'PDF':'DOC'}</span><span className="studio-file-name"><strong>{file.filename}</strong><small>{formatBytes(file.size_bytes)} · {file.state}</small></span>
            </label>)}
          </div>
          <details className="studio-details"><summary>Add existing intelligence records</summary><label htmlFor="analysis-records">Owned record UUIDs, separated by commas or new lines</label><textarea id="analysis-records" rows={2} value={recordText} onChange={e=>setRecordText(e.target.value)} maxLength={1200} spellCheck={false}/><p className="muted">Files and records share a 16-source limit. The server rechecks ownership and source availability.</p></details>
          <details className="studio-details" open={!!(proofRecords||causalRecords||twinProfile)}><summary>Proofs, causal computations and personal preferences</summary>
            <label htmlFor="analysis-proofs">Checked proof record UUIDs · maximum two</label><textarea id="analysis-proofs" rows={2} value={proofRecords} onChange={e=>setProofRecords(e.target.value)} maxLength={100} spellCheck={false}/>
            <label htmlFor="analysis-causal">Causal result record UUIDs · maximum two</label><textarea id="analysis-causal" rows={2} value={causalRecords} onChange={e=>setCausalRecords(e.target.value)} maxLength={100} spellCheck={false}/>
            <label htmlFor="analysis-twin">Approved utility profile UUID · optional</label><input id="analysis-twin" value={twinProfile} onChange={e=>setTwinProfile(e.target.value)} maxLength={36}/>
            <p className="muted">Proof bundles are reverified and causal results replayed before synthesis. Utility profiles must match this analysis domain. Enter each record in one role only.</p>
          </details>
          <details className="studio-details" open={computationRecords.length>0}><summary>Discovery computations · maximum four</summary>
            <p className="muted">The complete model, inputs and source bindings are replayed before synthesis. Oversized mandatory context is rejected, never silently shortened.</p>
            {computationRecords.map(x=><div className="computation-chip" key={x.record_id}><div><strong>{x.family}</strong><code>{x.record_id}</code><small>{COMPUTATION_SCOPES[x.family]||'Owner source access'}{COMPUTATION_SCOPES[x.family]?' consent required':''}</small></div><button type="button" onClick={()=>setComputationRecords(old=>old.filter(y=>y.record_id!==x.record_id))}>Remove</button></div>)}
            <label htmlFor="computation-family">Replay family</label><select id="computation-family" value={computationFamily} onChange={e=>setComputationFamily(e.target.value)}>{Object.keys(COMPUTATION_SCOPES).map(x=><option key={x}>{x}</option>)}</select>
            <label htmlFor="computation-record">Completed result UUID</label><div className="inline"><input id="computation-record" value={computationId} onChange={e=>setComputationId(e.target.value)} maxLength={36}/><button type="button" disabled={!UUID.test(computationId)||computationRecords.length>=4} onClick={()=>{setComputationRecords(old=>[...old.filter(x=>x.record_id!==computationId),{record_id:computationId,family:computationFamily}]);setComputationId('');}}>Add result</button></div>
            {computationBlocked&&<p className="error">Enable the required processing scopes in Sovereign Lab to replay these results.</p>}
          </details>
        </section>

        <fieldset className="studio-fieldset studio-memory"><legend>Continuity and corrections</legend>
          <label><input type="checkbox" checked={includeMemory} onChange={e=>setIncludeMemory(e.target.checked)} disabled={submitting||!memoryAllowed&&!includeMemory}/><span><strong>Recall approved memories</strong><small>Use relevant owner memories with their source lineage.</small></span></label>
          <label><input type="checkbox" checked={includeCorrections} onChange={e=>setIncludeCorrections(e.target.checked)} disabled={submitting||!memoryAllowed&&!includeCorrections}/><span><strong>Apply reviewed correction rules</strong><small>Check the analysis against your source-backed corrections.</small></span></label>
          <div className="studio-consent-state"><span>{memoryAllowed?'Memory consent is enabled.':'Memory consent is required for both options.'}</span><button type="button" onClick={onOpenLab}>Manage permissions</button></div>
        </fieldset>

        <details className="studio-details studio-computation"><summary>Formal constraints and scenario inputs <span>Optional</span></summary>
          <p className="muted">Supply explicit machine-readable assumptions. Solvers check the encoded model; scenario intervals are conditional on your chosen distributions.</p>
          <div className="studio-editor-header"><label htmlFor="analysis-formal">Formal problem JSON</label><button type="button" onClick={()=>setFormal(json(FORMAL_EXAMPLE))}>Load a labeled example</button></div>
          <textarea id="analysis-formal" className="studio-json-input" value={formal} onChange={e=>setFormal(e.target.value)} rows={6} spellCheck={false} maxLength={262144} aria-describedby="formal-help"/>
          <p className="muted" id="formal-help">The example encodes a capital requirement of 100, debt capped at 60 and equity capped at 30. It is a synthetic solver example, not an uploaded source.</p>
          <label htmlFor="analysis-simulation">Simulation specification JSON</label>
          <textarea id="analysis-simulation" className="studio-json-input" value={simulation} onChange={e=>setSimulation(e.target.value)} rows={6} spellCheck={false} maxLength={262144}/>
          <div className="studio-consent-state"><span>{simulationAllowed?'Simulation consent is enabled.':'A simulation requires consent in Sovereign Lab.'}</span><button type="button" onClick={onOpenLab}>Manage permissions</button></div>
          <JsonDetails title="Server input schema and exact constraints" value={operation?.input_schema}/>
        </details>

        <details className="studio-details"><summary>Domain and resource budget</summary><div className="studio-budget-grid">
          <label htmlFor="analysis-domain">Domain<input id="analysis-domain" value={domain} onChange={e=>setDomain(e.target.value)} maxLength={64} pattern="[a-z0-9][a-z0-9_.-]{0,63}" required/></label>
          <label htmlFor="analysis-output-budget">Output token limit<input id="analysis-output-budget" type="number" min={128} max={3072} step={128} value={maxTokens} onChange={e=>setMaxTokens(Number(e.target.value))}/></label>
          <label htmlFor="analysis-context-budget">Context unit limit<input id="analysis-context-budget" type="number" min={2000} max={20000} step={1000} value={maxContext} onChange={e=>setMaxContext(Number(e.target.value))}/></label>
        </div><p className="muted">Context units use the server’s reported accounting method. They are not a verified provider-token measurement.</p></details>
        <div className="studio-submit"><button className="studio-primary" type="submit" disabled={loading||submitting||!operation||!question.trim()||optionalBlocked}>{submitting?'Submitting analysis…':'Run intelligence analysis'}<span aria-hidden="true">↗</span></button><p>Source permissions are checked again before results publish.</p></div>
      </form>

      <section className="studio-output panel" aria-labelledby="studio-result-title" aria-busy={viewing||running}>
        <div className="studio-section-title"><div><p className="eyebrow">ANALYSIS RECORD</p><h2 id="studio-result-title">{viewing?'Loading analysis':task?'Your analysis':'A traceable answer'}</h2></div>{task&&<span className={`status ${task.state==='complete'?'ok':running?'idle':''}`}>{task.state}</span>}</div>
        {task&&<div className="studio-run-id"><code>{task.id}</code>{task.created_at&&<time dateTime={task.created_at}>{new Date(task.created_at).toLocaleString()}</time>}</div>}
        {pollError&&<p className="studio-error" role="status">{pollError}</p>}
        {readError&&<p className="studio-error" role="alert">This analysis is unavailable. Source or consent withdrawal can invalidate a prior result. {readError}</p>}
        {viewing?<div className="studio-waiting" role="status"><span className="studio-spinner" aria-hidden="true"/><h3>Loading the authorized record</h3></div>:running?<div className="studio-waiting" role="status"><span className="studio-spinner" aria-hidden="true"/><p className="eyebrow">{task?.state==='queued'?'AWAITING WORKER':'WORKFLOW RUNNING'}</p><h3>{task?.state==='queued'?'Your analysis is queued.':'The analysis is in progress.'}</h3><p>The server reports stage timings when the result is committed. This view does not estimate progress or invent completed stages.</p><button type="button" onClick={()=>void cancel()} disabled={cancelling}>{cancelling?'Cancelling…':'Cancel publication'}</button></div>:task?.state==='failed'||task?.state==='cancelled'?<div className="studio-waiting"><span className="studio-terminal" aria-hidden="true">{task.state==='failed'?'!':'—'}</span><h3>{task.state==='failed'?'The workflow did not publish a result.':'Publication was cancelled.'}</h3><p>{task.error_code||'No additional error category was reported.'}</p><p className="muted">Review your inputs, source availability, permissions and configured runtimes before starting a new request.</p><JsonDetails title="Reported failure stage diagnostics" value={task.diagnostics}/></div>:task?.state==='complete'&&!result?<div className="studio-waiting"><h3>The result body is unavailable.</h3><p>A completed task can outlive its readable result. Reopen the record to check its current authorization and retention state.</p><button type="button" disabled={submitting} onClick={()=>void inspect(task.id)}>Recheck result</button></div>:result?<>
          {result.question&&<details className="studio-submitted-question"><summary>Submitted question</summary><pre>{result.question}</pre></details>}<div className="studio-tabs" role="tablist" aria-label="Analysis views">{(['answer','evidence','execution'] as const).map(value=><button key={value} id={`studio-tab-${value}`} type="button" role="tab" aria-selected={tab===value} aria-controls={`studio-panel-${value}`} tabIndex={tab===value?0:-1} onKeyDown={event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;event.preventDefault();const order=['answer','evidence','execution'] as const;const index=order.indexOf(value);const next=event.key==='Home'?0:event.key==='End'?2:(index+(event.key==='ArrowRight'?1:2))%3;setTab(order[next]);document.getElementById(`studio-tab-${order[next]}`)?.focus();}} onClick={()=>setTab(value)}>{value==='answer'?'Answer':value==='evidence'?`Evidence · ${evidenceItems.length}`:'Execution'}</button>)}</div>
          {tab==='answer'&&<div id="studio-panel-answer" role="tabpanel" aria-labelledby="studio-tab-answer" className="studio-result-panel"><pre className="studio-answer">{result.answer||'The server returned no answer text.'}</pre>{Array.isArray(result.assumptions)&&result.assumptions.length>0&&<section className="studio-assumptions"><h3>Assumptions and limits</h3><ul>{result.assumptions.map((text,index)=><li key={index}>{text}</li>)}</ul></section>}<JsonDetails title="Verification record" value={result.verification}/><div className="studio-result-actions"><button type="button" className="studio-primary" disabled={!UUID.test(result.record_id)} onClick={()=>onContinue(result.record_id)}>Continue in workspace <span aria-hidden="true">↗</span></button><button type="button" onClick={()=>download(task!)}>Export analysis</button></div><p className="muted">Follow-up chat rechecks this record and its source permissions. A checked citation or a successful review does not establish every claim as fact.</p></div>}
          {tab==='evidence'&&<div id="studio-panel-evidence" role="tabpanel" aria-labelledby="studio-tab-evidence" className="studio-result-panel"><p className="muted">Exact selected passages and their recorded authority. Source content remains untrusted input.</p>{evidenceItems.length===0?<p className="studio-empty-small">No source passages were included. The answer should be evaluated with that limitation.</p>:<div className="studio-evidence-list">{evidenceItems.map((item,index)=><details className="studio-evidence-item" key={`${item.id}-${index}`}><summary><span className="studio-evidence-number">{String(index+1).padStart(2,'0')}</span><span><strong>{item.citation||item.id}</strong><small>{item.kind} · {item.authority}</small></span></summary><pre>{item.text}</pre><dl><div><dt>Source</dt><dd>{item.source_id}</dd></div>{typeof item.relevance==='number'&&Number.isFinite(item.relevance)&&<div><dt>Selection score</dt><dd>{item.relevance.toFixed(4)}</dd></div>}</dl><JsonDetails title="Exact source locator" value={item.locator}/></details>)}</div>}<JsonDetails title="Selection and context accounting" value={result.evidence?.stats}/></div>}
          {tab==='execution'&&<div id="studio-panel-execution" role="tabpanel" aria-labelledby="studio-tab-execution" className="studio-result-panel"><h3>Measured stages</h3>{Array.isArray(result.stages)&&result.stages.length>0?<ol className="studio-stage-list">{result.stages.map((stage,index)=><li key={`${stage.name}-${index}`}><span className="studio-stage-index">{String(index+1).padStart(2,'0')}</span><div><strong>{stage.name.replaceAll('_',' ')}</strong><small>{stage.status}</small></div><span>{duration(stage.latency_ms)}</span></li>)}</ol>:<p className="muted">No stage timings were reported.</p>}<JsonDetails title="Execution plan" value={result.plan}/><JsonDetails title="Model usage" value={result.model_usage}/><JsonDetails title="Adversarial review record" value={result.review}/>{Object.entries(result.computations||{}).map(([name,value])=><JsonDetails key={name} title={name.replaceAll("_"," ")+" · checked computation"} value={value}/>)}<JsonDetails title="Approved personal preferences" value={result.personal_preferences}/><JsonDetails title="Verification checks" value={result.verification}/><button type="button" onClick={()=>download(task!)}>Export complete record</button></div>}
        </>:!readError&&<div className="studio-empty"><svg viewBox="0 0 260 150" aria-hidden="true"><path d="M30 35 L105 35 L155 75 L225 75 M30 115 L105 115 L155 75 M105 35 L105 115"/><circle cx="30" cy="35" r="7"/><circle cx="30" cy="115" r="7"/><circle cx="105" cy="35" r="7"/><circle cx="105" cy="115" r="7"/><circle cx="155" cy="75" r="10"/><circle cx="225" cy="75" r="7"/></svg><h3>Your sources. One inspectable analysis.</h3><p>Submit a question to see the answer, selected evidence, computation results and measured execution stages here.</p><div><span>Evidence lineage</span><span>Bounded computation</span><span>Explicit uncertainty</span></div></div>}
        <section className="studio-history" aria-labelledby="studio-history-title"><div className="studio-section-title"><h3 id="studio-history-title">Recent analyses</h3><button type="button" onClick={()=>void refreshView()} disabled={loading||refreshing}>Refresh</button></div>{loading?<p className="muted">Loading…</p>:tasks.length===0?<p className="muted">Your first submitted analysis will appear here.</p>:<div className="studio-history-list">{tasks.slice(0,15).map(item=><button type="button" key={item.id} className={task?.id===item.id?'selected':''} disabled={submitting||viewing} onClick={()=>void inspect(item.id)}><span><strong>{item.id.slice(0,8)}</strong><small>{new Date(item.created_at).toLocaleString()}</small></span><span className={`status ${item.state==='complete'?'ok':''}`}>{item.state}</span></button>)}</div>}</section>
      </section>
    </div>
  </main>;
}
