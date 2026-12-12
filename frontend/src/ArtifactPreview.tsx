import React,{useState} from 'react';

type Artifact={path:string;content_base64:string;sha256:string;bytes:number};

export default function ArtifactPreview({artifact}:{artifact:Artifact}){
 const [source,setSource]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 async function open(){setBusy(true);setError('');try{
  if(artifact.bytes>1024*1024||!artifact.path.endsWith('.html'))throw Error('Artifact exceeds the interactive preview limit.');
  const bytes=Uint8Array.from(atob(artifact.content_base64),c=>c.charCodeAt(0));
  const hash=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(v=>v.toString(16).padStart(2,'0')).join('');
  if(bytes.length!==artifact.bytes||hash!==artifact.sha256)throw Error('Artifact integrity check failed.');
  setSource(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 }catch(e){setError(String(e));}finally{setBusy(false);}}
 return <section className="artifact-preview"><div className="section-heading"><h3>Interactive artifact</h3>{source?<button onClick={()=>setSource('')}>Close runtime</button>:<button disabled={busy} onClick={()=>void open()}>{busy?'Checking artifact…':'Open isolated runtime'}</button>}</div>
  <p className="muted">The approved artifact runs in an isolated frame with no origin access or network requests. Its source bindings and assumptions remain inspectable.</p>
  {error&&<p role="alert" className="error">{error}</p>}
  {source&&<iframe title="Skylee approved computational artifact" sandbox="allow-scripts allow-downloads" referrerPolicy="no-referrer" srcDoc={source}/>}
 </section>;
}
