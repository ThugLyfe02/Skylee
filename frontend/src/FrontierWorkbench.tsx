import React, {useEffect, useMemo, useRef, useState} from 'react';
import {call} from './api';
import {DISCOVERY_FAMILIES,REPLAY_OPERATIONS as DISCOVERY_REPLAY_OPERATIONS} from './DiscoveryCapabilities';
import {HORIZON_FAMILIES,HORIZON_REPLAY_OPERATIONS,horizonStarter,ExactQuote} from './HorizonCapabilities';
import ArtifactPreview from './ArtifactPreview';
import VoiceCapture from './VoiceCapture';

export type AnalysisSeed={id:string; role:'source'|'proof'|'causal'|'twin'|'computation'; family?:string; nonce:string};
type Json=Record<string,unknown>;
type Schema={type?:string; title?:string; description?:string; properties?:Record<string,Schema>; required?:string[]; items?:Schema; default?:unknown; enum?:unknown[]; const?:unknown; anyOf?:Schema[]; $ref?:string; $defs?:Record<string,Schema>; minimum?:number};
type Operation={operation:string; consent:string|null; input_schema:Schema; conditional_consents?:Record<string,string[]>};
type Task={id:string; operation:string; state:string; created_at:string; error_code?:string; result?:Json};
type Source={id:string; kind:string; payload:Json; payload_sha256:string};
type Artifact={path:string; content_base64:string; sha256:string; bytes:number};
export type Feature={key:string; name:string; tag:string; description:string; boundary:string; steps:string[]; operations:string[]};
const FAMILIES:Feature[]=[
 {key:'proof',name:'Proof studio',tag:'EXACT RATIONAL CERTIFICATES',description:'Turn a cited claim into a reviewable formal encoding, then check its proof.',boundary:'The proof covers approved premises and encoding. It does not certify legal or factual truth.',steps:['Bind exact passages','Review the proposed encoding','Check and export the certificate'],operations:['proof.propose','proof.check']},
 {key:'causal',name:'Causal observatory',tag:'INTERVENTION & COUNTERFACTUAL',description:'Trace a change through explicit structural equations and compare alternate worlds.',boundary:'Effects are conditional on declared mechanisms, noise and time assumptions.',steps:['Define and approve the SCM','Replace an equation with do(X=x)','Replay a unit or paired simulation'],operations:['causal.define','causal.intervene','causal.counterfactual']},
 {key:'exchange',name:'Encrypted convergence',tag:'EXPERIMENTAL · OFF BY DEFAULT',description:'Evaluate a fixed enrolled cohort with public CKKS context and contributor signatures.',boundary:'Client-held cohort key; no MPC, zero-knowledge or access-pattern secrecy claim. Use a dedicated worker.',steps:['Create the cohort with the local CLI','Import signed encrypted contributions','Evaluate, decrypt locally, finalize an alert'],operations:['exchange.import_cohort','exchange.import_contribution','exchange.evaluate','exchange.finalize_alert']},
 {key:'canary',name:'Recipient canaries',tag:'SIGNED DOCUMENT VARIANTS',description:'Issue inspectable recipient copies and examine a supplied file for their markers.',boundary:'A recovered marker identifies a variant, not who leaked it. Markers can be copied or removed.',steps:['Choose an owned text or PDF','Issue explicit recipient variants','Compare a candidate with selected issuances'],operations:['canary.issue','canary.inspect']},
 {key:'twin',name:'Private utility twin',tag:'OWNER-REVIEWED PREFERENCES',description:'Learn which tradeoffs you prefer from explicit pairwise decisions.',boundary:'A personal choice model with a held-out gate. No impersonation or automatic external action.',steps:['Record choices with a fixed rubric','Fit against separate validation decisions','Approve a profile and use it in analysis'],operations:['twin.preference','twin.fit','twin.activate','twin.rank']},
 {key:'binary',name:'Binary intelligence',tag:'STATIC & ISOLATED ANALYSIS',description:'Inspect binaries, packet framing and SQLite structure before reasoning over reports.',boundary:'Uploaded samples are never executed. Ghidra and tshark require a pinned isolated analyzer.',steps:['Upload an owned binary or capture','Inspect bounded structures','Optionally run the enrolled deep analyzer'],operations:['binary.inspect','pcap.inspect','sqlite.inspect','analysis.deep']},
 {key:'research',name:'Cross-language radar',tag:'ORIGINAL-PRESERVING RETRIEVAL',description:'Collect approved primary sources, translate bound passages and search across languages.',boundary:'Original quotations remain available. Translation is local and its semantic equivalence is unproved.',steps:['Collect operator-allowlisted URLs','Bind and translate exact original passages','Retrieve with translated queries and RRF'],operations:['research.multilingual_collect','research.translate','research.crosslingual_retrieve']},
 {key:'threshold',name:'Threshold vault',tag:'CLIENT-HELD QUORUM KEYS',description:'Register encrypted split-key packages and control a timed release policy.',boundary:'Shares stay with custodians. A policy receipt cannot erase exported keys or recall plaintext.',steps:['Seal and split locally with the CLI','Register the public policy and ciphertext','Heartbeat, cancel or obtain a release receipt'],operations:['threshold.register','threshold.heartbeat','threshold.release','threshold.cancel']},
 {key:'insight',name:'Divergence lens',tag:'EVIDENCE & TAIL SCENARIOS',description:'Compare an explicit baseline with independent, source-bound observations.',boundary:'KL and Jensen–Shannon measure disagreement. Surprise is not truth or predictive alpha.',steps:['Declare the baseline distribution','Bind independently grouped observations','Inspect posterior shifts and assumptions'],operations:['insight.compare']},
 {key:'connector',name:'Protocol forge',tag:'ENROLLED READ OPERATIONS',description:'Compile bounded OpenAPI schemas into typed contracts and restricted requests.',boundary:'Origins, paths and read-only attestations come from the operator. Secrets never enter request JSON.',steps:['Enroll a spec digest and exact operations','Compile and validate against the contract','Execute a scoped, pinned HTTPS request'],operations:['connector.compile','connector.validate','connector.execute']},
];
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ACTIVE=new Set(['queued','running']);
const REPLAY_OPERATIONS={...DISCOVERY_REPLAY_OPERATIONS,...HORIZON_REPLAY_OPERATIONS};

function skeleton(schema:Schema,root:Schema,depth=0):unknown{
 if(depth>10)return null;
 if(schema.$ref){const key=schema.$ref.split('/').pop()!;return skeleton(root.$defs?.[key]||{},root,depth+1);}
 if(schema.default!==undefined)return schema.default;
 if(schema.const!==undefined)return schema.const;
 if(schema.enum)return schema.enum[0];
 if(schema.anyOf)return skeleton(schema.anyOf.find(x=>x.type!=='null')||schema.anyOf[0],root,depth+1);
 if(schema.type==='object'||schema.properties){const output:Json={};for(const key of schema.required||[]){output[key]=skeleton(schema.properties?.[key]||{},root,depth+1);}return output;}
 if(schema.type==='array')return [];
 if(schema.type==='boolean')return false;
 if(schema.type==='number'||schema.type==='integer')return schema.minimum??0;
 return '';
}
function exportJSON(filename:string,value:unknown){const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function role(operation:string):AnalysisSeed['role']{
 if(REPLAY_OPERATIONS[operation])return 'computation';
 return operation==='proof.check'?'proof':operation.startsWith('causal.')&&operation!=='causal.define'?'causal':operation==='twin.activate'?'twin':'source';
}
function strings(value:unknown,path='',depth=0):{pointer:string;text:string}[]{
 if(depth>8)return [];
 if(typeof value==='string')return value.trim()?[{pointer:path,text:value}]:[];
 if(!value||typeof value!=='object')return [];
 const sensitive=/private.?key|secret|password|access.?token|refresh.?token|authorization|ciphertext|compiled|pii|base64|embedding|weights|token$/i;
 return Object.entries(value).slice(0,100).filter(([k])=>!sensitive.test(k)).flatMap(([k,v])=>strings(v,path+'/'+k.replaceAll('~','~0').replaceAll('/','~1'),depth+1)).slice(0,128);
}
async function artifactDownload(a:Artifact){
 const bytes=Uint8Array.from(atob(a.content_base64),c=>c.charCodeAt(0));
 const hash=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(v=>v.toString(16).padStart(2,'0')).join('');
 if(bytes.length!==a.bytes||hash!==a.sha256)throw Error('Artifact integrity check failed.');
 const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));const link=document.createElement('a');link.href=url;link.download=(a.path.split('/').pop()||'artifact').replace(/[^A-Za-z0-9_.-]/g,'_');link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}

export default function FrontierWorkbench({token,active,onAnalyze,onOpenLab,profile='frontier'}:{token:string;active:boolean;onAnalyze:(seed:AnalysisSeed)=>void;onOpenLab:()=>void;profile?:'frontier'|'discovery'|'horizon'}){
 const families=profile==='horizon'?HORIZON_FAMILIES:profile==='discovery'?DISCOVERY_FAMILIES:FAMILIES;
 const [catalog,setCatalog]=useState<Operation[]>([]),[consents,setConsents]=useState<{scope:string;enabled:boolean}[]>([]),[tasks,setTasks]=useState<Task[]>([]);
 const [family,setFamily]=useState(families[0]),[operation,setOperation]=useState(families[0].operations[0]),[payload,setPayload]=useState('{}');
 const [selected,setSelected]=useState<Task|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [revokeConfirmation,setRevokeConfirmation]=useState('');
 const [sourceId,setSourceId]=useState(''),[source,setSource]=useState<Source|null>(null),[pointer,setPointer]=useState(''),[start,setStart]=useState(0),[quoteText,setQuoteText]=useState('');
 const admission=useRef<{body:string;key:string}|null>(null);
 const operationRef=useRef(operation);operationRef.current=operation;
 function formFor(name:string,contract:Operation|undefined,exact?:ExactQuote):Json{
  const base=contract?skeleton(contract.input_schema,contract.input_schema) as Json:{};
  return profile==='horizon'?horizonStarter(name,base,exact):base;
 }
 const spec=catalog.find(x=>x.operation===operation), fields=useMemo(()=>source?strings(source.payload):[],[source]);
 const allowed=!spec?.consent||consents.some(x=>x.scope===spec.consent&&x.enabled);
 const operationSet=useMemo(()=>new Set(families.flatMap(f=>f.operations)),[families]);
 useEffect(()=>{if(!active)return;const c=new AbortController();void Promise.all([
  call<{operations:Operation[]}>(token,'/v1/sovereign/capabilities',{signal:c.signal}),
  call<{consents:{scope:string;enabled:boolean}[]}>(token,'/v1/sovereign/consents',{signal:c.signal}),
  call<{tasks:Task[]}>(token,'/v1/sovereign/tasks',{signal:c.signal})
 ]).then(([o,s,t])=>{if(!c.signal.aborted){setCatalog(o.operations);setConsents(s.consents);setTasks(t.tasks.filter(x=>operationSet.has(x.operation)));const name=operationRef.current;const contract=o.operations.find(x=>x.operation===name);if(contract)setPayload(old=>old==='{}'?JSON.stringify(formFor(name,contract),null,2):old);}}).catch(e=>{if(!c.signal.aborted)setError(String(e));});return()=>c.abort();},[token,active]);
 useEffect(()=>{if(!active||!selected||!ACTIVE.has(selected.state))return;const c=new AbortController();let timer:ReturnType<typeof setTimeout>;const poll=async()=>{try{const value=await call<Task>(token,`/v1/sovereign/tasks/${selected.id}`,{signal:c.signal});if(!c.signal.aborted){setSelected(value);setTasks(old=>[value,...old.filter(x=>x.id!==value.id)].slice(0,100));}}catch(e){if(!c.signal.aborted)setError(String(e));}if(!c.signal.aborted)timer=setTimeout(poll,1800);};timer=setTimeout(poll,1000);return()=>{c.abort();clearTimeout(timer);};},[selected?.id,selected?.state,token,active]);
 function selectOperation(name:string){setOperation(name);setError('');setNotice('');const contract=catalog.find(x=>x.operation===name);setPayload(JSON.stringify(formFor(name,contract,quoteValid&&quote?quote:undefined),null,2));}
 async function run(){if(busy||!spec)return;setBusy(true);setError('');setNotice('');try{
  if(new TextEncoder().encode(payload).length>8*1024*1024-1024)throw Error('Request exceeds the editor byte limit.');
  const value=JSON.parse(payload);if(!value||Array.isArray(value)||typeof value!=='object')throw Error('Request JSON must be an object.');
  const body=JSON.stringify({operation,payload:value});if(admission.current?.body!==body)admission.current={body,key:crypto.randomUUID()};
  const accepted=await call<{task_id:string;state:string}>(token,'/v1/sovereign/tasks',{method:'POST',body:JSON.stringify({operation,payload:value,idempotency_key:admission.current.key})});
  const task={id:accepted.task_id,state:accepted.state,operation,created_at:new Date().toISOString()};setSelected(task);setTasks(old=>[task,...old.filter(x=>x.id!==task.id)]);admission.current=null;
  if(!ACTIVE.has(accepted.state))setSelected(await call<Task>(token,`/v1/sovereign/tasks/${accepted.task_id}`));
  setNotice('Accepted. You can inspect the result and its source bindings when the durable worker finishes.');
 }catch(e){setError(String(e));}finally{setBusy(false);}}
 async function inspect(id:string){try{setError('');setSelected(await call<Task>(token,`/v1/sovereign/tasks/${id}`));}catch(e){setSelected(null);setError(String(e));}}
 async function loadSource(){setError('');setSource(null);setRevokeConfirmation('');try{
  if(!UUID.test(sourceId))throw Error('Enter an owned source UUID.');
  const value=await call<Source>(token,`/v1/sovereign/records/${sourceId}`);
  if(/^(exchange\.|threshold\.|privacy\.raw_|privacy\.shard_|bounty\.approval|portable\.package$|credential\.private$)/.test(value.kind))throw Error('Opaque privacy artifacts are excluded from language-model evidence.');
  setSource(value);const first=strings(value.payload)[0];setPointer(first?.pointer||'');setQuoteText('');setStart(0);
 }catch(e){setError(String(e));}}
 async function revokeSource(){
  if(!source||source.kind.startsWith('source.')||revokeConfirmation!==source.id||busy)return;
  const target=source.id;setBusy(true);setError('');setNotice('');
  try{const r=await call<{revoked_records:number}>(token,`/v1/sovereign/records/${target}`,{method:'DELETE'});setSource(null);setQuoteText('');setRevokeConfirmation('');setSelected(null);setTasks([]);setNotice(`Revocation committed: ${r.revoked_records} records revoked. Reload affected tasks before reuse.`);}
  catch(e){setError(String(e));}finally{setBusy(false);}
 }
 const original=fields.find(x=>x.pointer===pointer)?.text||'';
 const quoteValid=!!source&&!!quoteText.trim()&&[...original].slice(start,start+[...quoteText].length).join('')===quoteText;
 const quote=source?{source_id:source.id,payload_sha256:source.payload_sha256,pointer,start,text:quoteText}:null;
 const proofQuote=source?{binding_id:'source_passage',source_id:source.id,pointer,start,quote:quoteText,expected_source_sha256:source.payload_sha256}:null;
 const result=selected?.state==='complete'?selected.result:undefined;
 const recordId=typeof result?.record_id==='string'?result.record_id:null;
 const binaryArtifacts=Array.isArray(result?.artifacts)?result.artifacts as Artifact[]:[];
 const canAnalyze=recordId&&selected&&!/^(exchange\.|threshold\.|privacy\.shard_plan$|privacy\.shard_approve$|bounty\.approve$|portable\.seal$|credential\.issue$|credential\.disclose$|royalty\.settle$)/.test(selected.operation);
 return <main className="frontier-page"><header className="frontier-title"><div><p className="eyebrow">SKYLEE / {profile==='horizon'?'HORIZON / AXIOM V7.1':profile==='discovery'?'DISCOVERY SYSTEMS / V5':'FRONTIER SYSTEMS'}</p><h1>{profile==='horizon'?'Measure. Adapt. Extend.':profile==='discovery'?'Model. Test. Discover.':'Reason. Verify. Compound.'}</h1><p>{profile==='horizon'?'Private context, executable models, adversarial reasoning and verified evidence.':profile==='discovery'?'Twenty workspaces for geometric discovery, executable decisions and source-bound experiments.':'Ten workspaces for private evidence, executable checks and controlled intelligence.'}</p></div><span className="frontier-live"><i/> {catalog.filter(x=>operationSet.has(x.operation)).length} OPERATIONS</span></header>
  <div className="frontier-map" aria-label="Capability families">{families.map((f,i)=><button key={f.key} className={f.key===family.key?'frontier-card selected':'frontier-card'} onClick={()=>{setFamily(f);selectOperation(f.operations[0]);}} aria-pressed={f.key===family.key}><span className="frontier-number">{String(i+1).padStart(2,'0')}<span>↗</span></span><strong>{f.name}</strong><small>{f.tag}</small></button>)}</div>
  <section className="frontier-brief"><div><p className="eyebrow">{family.tag}</p><h2>{family.name}</h2><p>{family.description}</p></div><ol>{family.steps.map(step=><li key={step}>{step}</li>)}</ol><p className="frontier-boundary">{family.boundary}</p></section>
  {error&&<p role="alert" className="error">{error}</p>}{notice&&<p role="status" className="lab-notice">{notice}</p>}
  {profile==='horizon'&&family.key==='voice'&&<VoiceCapture token={token} active={active} onUploaded={chunk=>{
   const contract=catalog.find(x=>x.operation==='voice.append');
   let current:Json={};try{if(operation==='voice.append'){const parsed=JSON.parse(payload);if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))current=parsed;}}catch{current={};}
   const startMs=typeof current.start_ms==='number'&&Number.isSafeInteger(current.start_ms)&&current.start_ms>=0&&current.start_ms<=1_788_000?current.start_ms:0;
   setOperation('voice.append');setPayload(JSON.stringify({...formFor('voice.append',contract),...current,segment:chunk.segment,start_ms:startMs,end_ms:startMs+Math.ceil(chunk.duration_ms)},null,2));
   setNotice('The verified audio file is in the request editor. Bind the current voice session and review sequence, times and approvals before submitting.');
  }}/>}
  <div className="frontier-work"><section className="panel"><div className="section-heading"><div><p className="eyebrow">01 / CONFIGURE</p><h2>Operation contract</h2></div><button onClick={onOpenLab}>Permissions</button></div>
   <label htmlFor={profile+"-frontier-operation"}>Operation</label><select id={profile+"-frontier-operation"} value={operation} onChange={e=>selectOperation(e.target.value)}>{family.operations.map(name=><option key={name} value={name}>{name}</option>)}</select>
   {spec?.consent&&<p className={allowed?'muted':'error'}>{spec.consent} consent {allowed?'enabled':'required'}</p>}
   {Object.keys(spec?.conditional_consents||{}).length>0&&<p className="muted">Additional processing scopes: {Object.keys(spec?.conditional_consents||{}).join(', ')}. Admission checks their current revisions.</p>}
   <div className="frontier-editor-head"><label htmlFor={profile+"-frontier-json"}>Request JSON</label><label className="frontier-import">Import JSON<input type="file" accept="application/json,.json" onChange={async e=>{const file=e.target.files?.[0];if(!file)return;if(file.size>8*1024*1024-1024){setError('JSON file exceeds the admission limit.');return;}try{setPayload(JSON.stringify(JSON.parse(await file.text()),null,2));}catch(err){setError(String(err));}e.target.value='';}}/></label></div>
   <textarea id={profile+"-frontier-json"} className="json-editor" spellCheck={false} value={payload} onChange={e=>setPayload(e.target.value)}/>
   <p className="muted">The generated form lists required fields. Supply real source IDs, explicit assumptions and approvals. Credentials and private keys belong in their designated runtimes.</p>
   <details><summary>Full server-validated schema</summary><pre className="schema-view">{JSON.stringify(spec?.input_schema||{},null,2)}</pre></details>
   <button className="primary frontier-run" disabled={!allowed||busy||!spec} onClick={()=>void run()}>{busy?'Submitting…':'Run bounded workflow'} <span>↗</span></button>
  </section><section className="panel frontier-result"><div className="section-heading"><div><p className="eyebrow">02 / INSPECT</p><h2>{selected?.state||'Result workspace'}</h2></div>{selected&&<button onClick={()=>exportJSON(`skylee-${selected.operation}-${selected.id}.json`,selected)}>Export</button>}</div>
   {selected?<><div className="frontier-job"><span>{selected.operation}</span><code>{selected.id}</code></div>{canAnalyze&&<button className="primary" onClick={()=>onAnalyze({id:recordId!,role:role(selected.operation),family:REPLAY_OPERATIONS[selected.operation],nonce:crypto.randomUUID()})}>Use in Intelligence Studio ↗</button>}{!!result?.bundle&&<button onClick={()=>exportJSON(`skylee-proof-${selected.id}.json`,result.bundle)}>Export standalone proof bundle</button>}{binaryArtifacts.map(a=><button key={a.path} onClick={()=>void artifactDownload(a).catch(e=>setError(String(e)))}>Download {a.path} · {a.bytes.toLocaleString()} bytes</button>)}
    {/^(artifact\.|spatial\.)/.test(selected.operation)&&binaryArtifacts.filter(a=>a.path.endsWith('.html')).map(a=><ArtifactPreview key={a.sha256} artifact={a}/>)}
    <pre className="result-view">{JSON.stringify(selected,null,2).slice(0,180000)}</pre>{ACTIVE.has(selected.state)&&<button onClick={async()=>{try{await call(token,`/v1/sovereign/tasks/${selected.id}`,{method:'DELETE'});await inspect(selected.id);}catch(e){setError(String(e));}}}>Cancel publication</button>}
   </>:<div className="empty-state"><span>INPUT → COMPUTATION → EVIDENCE</span><h3>A result you can inspect.</h3><p>Hashes, assumptions, citations and verification scope accompany each completed operation.</p></div>}
  </section></div>
  <div className="frontier-work"><section className="panel"><p className="eyebrow">SOURCE BINDING HELPER</p><h2>Anchor a claim to exact text</h2><div className="inline"><input aria-label="Owned source UUID" value={sourceId} onChange={e=>setSourceId(e.target.value)} placeholder="Owned file, interaction or record UUID"/><button onClick={()=>void loadSource()}>Read source</button></div>{source&&<><label htmlFor={profile+"-source-pointer"}>Original text field</label><select id={profile+"-source-pointer"} value={pointer} onChange={e=>{setPointer(e.target.value);setQuoteText('');setStart(0);}}>{fields.map(f=><option value={f.pointer} key={f.pointer}>{f.pointer}</option>)}</select><pre className="frontier-source-text">{original.slice(0,32000)}</pre><div className="inline"><label>Character offset<input type="number" min={0} max={[...original].length} value={start} onChange={e=>setStart(Number(e.target.value))}/></label><span className={`status ${quoteValid?'ok':''}`}>{quoteValid?'Exact span matches':'Select an exact span'}</span></div><textarea rows={3} maxLength={8000} value={quoteText} onChange={e=>setQuoteText(e.target.value)} aria-label="Exact source quote"/><details><summary>Translation / insight evidence JSON</summary><pre>{JSON.stringify(quote,null,2)}</pre></details><details><summary>Formal / causal source binding JSON</summary><pre>{JSON.stringify(proofQuote,null,2)}</pre></details>{quoteValid&&profile==='horizon'&&<button onClick={()=>{setPayload(JSON.stringify(formFor(operation,spec,quote!),null,2));setNotice('Selected passage bound into a fresh request. Review all remaining fields and approvals.');}}>Build request with this passage</button>}{quoteValid&&<button onClick={()=>exportJSON('skylee-source-binding.json',{quote,proofQuote})}>Export exact source binding</button>}{family.key==='axiom_hardening'&&!source.kind.startsWith('source.')&&<details><summary>Revoke a confirmed invalid record</summary><p className="error">This permanently revokes the selected derived record and its dependent lineage. Review the evidence first. Type its exact UUID to authorize revocation.</p><input aria-label="Confirm record UUID for revocation" value={revokeConfirmation} onChange={e=>setRevokeConfirmation(e.target.value)}/><button disabled={busy||revokeConfirmation!==source.id} onClick={()=>void revokeSource()}>Revoke selected record and descendants</button></details>}</>}</section>
   <section className="panel"><p className="eyebrow">YOUR EXECUTION LEDGER</p><h2>Recent frontier work</h2><div className="task-list">{tasks.length?tasks.slice(0,30).map(t=><button key={t.id} onClick={()=>void inspect(t.id)}><div><strong>{t.operation}</strong><small>{new Date(t.created_at).toLocaleString()}</small></div><span className={`status ${t.state==='complete'?'ok':''}`}>{t.state}</span></button>):<p className="muted">Completed and pending workflows will appear here. Only your authorized records are available.</p>}</div></section></div>
 </main>;
}
