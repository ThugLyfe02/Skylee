import React,{useEffect,useRef,useState} from 'react';
import {call} from './api';
import {captureToWav,VOICE_SECONDS} from './voicePcm';

export type VoiceChunk={file_id:string;file_sha256:string;duration_ms:number;sample_count:number;
 sample_rate:16000;channels:1;state:string;segment:{mode:'wav';file_id:string;file_sha256:string;language:string}};
type Clip={bytes:ArrayBuffer;samples:number;duration_ms:number};
type Capture={stream?:MediaStream;context:AudioContext;source?:MediaStreamAudioSourceNode;node?:AudioWorkletNode;
 gain?:GainNode;chunks:Float32Array[];samples:number;sequence:number;cancelled:boolean;finished:boolean;
 timer?:ReturnType<typeof setTimeout>;deadline?:ReturnType<typeof setTimeout>;ticker?:ReturnType<typeof setInterval>};
type Phase='idle'|'requesting'|'recording'|'stopping'|'encoding'|'ready'|'uploading';

function release(capture:Capture){
 capture.stream?.getTracks().forEach(track=>track.stop());
 if(capture.node){capture.node.port.onmessage=null;capture.node.disconnect();}
 capture.source?.disconnect();capture.gain?.disconnect();
 clearTimeout(capture.timer);clearTimeout(capture.deadline);clearInterval(capture.ticker);
 if(capture.context.state!=='closed')void capture.context.close().catch(()=>{});
}

/** Microphone capture starts only after explicit notice and a user gesture. */
export default function VoiceCapture({token,active,onUploaded}:{token:string;active:boolean;onUploaded:(chunk:VoiceChunk)=>void}){
 const [authorized,setAuthorized]=useState(false),[phase,setPhase]=useState<Phase>('idle'),[seconds,setSeconds]=useState(0);
 const [clip,setClip]=useState<Clip|null>(null),[url,setUrl]=useState(''),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [language,setLanguage]=useState('en'),[receipt,setReceipt]=useState<VoiceChunk|null>(null);
 const capture=useRef<Capture|null>(null),upload=useRef<AbortController|null>(null),alive=useRef(true),enabled=useRef(active);
 enabled.current=active;
 function discard(message='Local recording discarded.'){
  const current=capture.current;
  if(current){current.cancelled=true;release(current);capture.current=null;}
  upload.current?.abort();upload.current=null;
  if(alive.current){setClip(null);setReceipt(null);setPhase('idle');setSeconds(0);setNotice(message);}
 }
 useEffect(()=>{alive.current=true;return()=>{alive.current=false;const current=capture.current;if(current){current.cancelled=true;release(current);}capture.current=null;upload.current?.abort();};},[]);
 useEffect(()=>{if(!active){discard('Recording stops when this workspace is closed.');setAuthorized(false);}},[active]);
 useEffect(()=>{discard('');setAuthorized(false);},[token]);
 useEffect(()=>{
  const hidden=()=>{if(document.visibilityState==='hidden'&&capture.current)discard('Recording stopped because this page is hidden. Start again when visible.');};
  document.addEventListener('visibilitychange',hidden);return()=>document.removeEventListener('visibilitychange',hidden);
 },[]);
 useEffect(()=>{if(!clip){setUrl('');return;}const value=URL.createObjectURL(new Blob([clip.bytes],{type:'audio/wav'}));setUrl(value);return()=>URL.revokeObjectURL(value);},[clip]);

 function fail(current:Capture,message:string){
  if(capture.current!==current)return;current.cancelled=true;release(current);capture.current=null;
  if(alive.current){setError(message);setPhase('idle');setClip(null);}
 }
 async function finish(current:Capture,total:number,frames:number){
  if(capture.current!==current||current.cancelled||current.finished)return;
  current.finished=true;
  if(total!==current.samples||frames!==current.sequence){fail(current,'The audio channel dropped a frame. Please record a new chunk.');return;}
  release(current);setPhase('encoding');
  try{
   const encoded=await captureToWav(current.chunks,current.context.sampleRate);
   if(capture.current!==current||current.cancelled||!alive.current||!enabled.current)return;
   current.chunks=[];capture.current=null;setClip(encoded);setSeconds(encoded.duration_ms/1000);setPhase('ready');
   setNotice('Recording stopped. Preview the local WAV, then explicitly upload it to your private vault.');
  }catch(err){fail(current,String(err));}
 }
 function stop(){
  const current=capture.current;if(!current||current.cancelled||current.finished)return;
  setPhase('stopping');current.node?.port.postMessage({type:'stop'});
  clearTimeout(current.deadline);current.deadline=setTimeout(()=>fail(current,'The audio processor did not close cleanly. The incomplete clip was discarded.'),1500);
 }
 async function start(){
  if(!authorized||!active||capture.current||phase==='uploading')return;
  setError('');setNotice('');setClip(null);setReceipt(null);setSeconds(0);setPhase('requesting');
  if(!window.isSecureContext||!navigator.mediaDevices?.getUserMedia){setError('Microphone capture requires HTTPS or localhost and browser permission.');setPhase('idle');return;}
  let context:AudioContext;
  try{context=new AudioContext({sampleRate:16000,latencyHint:'interactive'});}catch{try{context=new AudioContext();}catch(err){setError(String(err));setPhase('idle');return;}}
  const current:Capture={context,chunks:[],samples:0,sequence:0,cancelled:false,finished:false};capture.current=current;
  try{
   if(!context.audioWorklet)throw Error('This browser does not support the bounded audio worklet.');
   await context.resume();
   const stream=await navigator.mediaDevices.getUserMedia({audio:{channelCount:1,echoCancellation:false,noiseSuppression:false,autoGainControl:false},video:false});
   if(capture.current!==current||current.cancelled||!alive.current||!enabled.current){stream.getTracks().forEach(track=>track.stop());release(current);return;}
   current.stream=stream;
   for(const track of stream.getAudioTracks())track.addEventListener('ended',()=>{
    if(capture.current===current&&!current.cancelled&&!current.finished)fail(current,'Microphone access ended. The unfinished recording was discarded.');
   });
   const base=(import.meta.env as unknown as {BASE_URL?:string}).BASE_URL||'/';
   await context.audioWorklet.addModule(`${base}voice-capture-processor.js`);
   if(capture.current!==current||current.cancelled||!alive.current||!enabled.current){release(current);return;}
   current.source=context.createMediaStreamSource(stream);current.node=new AudioWorkletNode(context,'skylee-voice-capture',{numberOfInputs:1,numberOfOutputs:1,outputChannelCount:[1]});
   current.gain=context.createGain();current.gain.gain.value=0;
   current.node.port.onmessage=event=>{
    if(capture.current!==current||current.cancelled||current.finished)return;
    const data=event.data;
    if(data?.type==='samples'){
     if(data.sequence!==current.sequence||!(data.samples instanceof Float32Array)||data.samples.length>4096||current.samples+data.samples.length>VOICE_SECONDS*context.sampleRate){fail(current,'Audio framing failed the bounded capture check.');return;}
     current.sequence++;current.samples+=data.samples.length;current.chunks.push(data.samples);
    }else if(data?.type==='done')void finish(current,data.total,data.frames);
   };
   current.node.onprocessorerror=()=>fail(current,'The local audio processor stopped unexpectedly.');
   current.source.connect(current.node);current.node.connect(current.gain);current.gain.connect(context.destination);
   const began=performance.now();setPhase('recording');setNotice('Microphone is recording locally. Nothing is being uploaded.');
   current.ticker=setInterval(()=>{if(alive.current)setSeconds(Math.min(VOICE_SECONDS,(performance.now()-began)/1000));},100);
   current.timer=setTimeout(stop,VOICE_SECONDS*1000);
  }catch(err){fail(current,String(err));}
 }
 async function uploadClip(){
  if(!clip||!authorized||phase!=='ready'||receipt)return;
  setError('');setPhase('uploading');const controller=new AbortController();upload.current=controller;
  try{
   const digest=[...new Uint8Array(await crypto.subtle.digest('SHA-256',clip.bytes))].map(x=>x.toString(16).padStart(2,'0')).join('');
   if(controller.signal.aborted)return;
   const result=await call<{file_id:string;state:string;sha256:string}>(token,'/v1/files',{method:'POST',
    headers:{'Content-Type':'audio/wav','X-Filename':encodeURIComponent(`skylee-voice-${new Date().toISOString().replace(/[:.]/g,'-')}.wav`)},
    body:new Blob([clip.bytes],{type:'audio/wav'}),signal:controller.signal});
   if(controller.signal.aborted||!alive.current||!enabled.current)return;
   if(result.sha256!==digest||!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(result.file_id))throw Error('Uploaded file receipt did not match the local recording.');
   const item:VoiceChunk={file_id:result.file_id,file_sha256:digest,duration_ms:clip.duration_ms,sample_count:clip.samples,
    sample_rate:16000,channels:1,state:result.state,segment:{mode:'wav',file_id:result.file_id,file_sha256:digest,language}};
   setReceipt(item);setPhase('ready');setNotice('Uploaded to your private vault. Open an authorized voice session, then use this file in voice.append.');onUploaded(item);
  }catch(err){if(!controller.signal.aborted&&alive.current){setError(String(err)+' An interrupted upload may already exist in your vault; inspect it before retrying.');setPhase('ready');}}
  finally{if(upload.current===controller)upload.current=null;}
 }
 if(!active)return null;
 const running=phase==='recording'||phase==='stopping',locked=phase==='requesting'||running||phase==='encoding'||phase==='uploading';
 return <section className="panel voice-capture" aria-label="Visible microphone capture"><div className="section-heading"><div><p className="eyebrow">LOCAL AUDIO / EXPLICIT CAPTURE</p><h2>Record a short source chunk</h2></div><span className={`status ${running?'recording':''}`} role="status">{running?'● RECORDING':phase.toUpperCase()} · {seconds.toFixed(1)}s / {VOICE_SECONDS}s</span></div>
  <p>Your microphone records only after Start. The recording stops after twelve seconds, on cancel, or when this page becomes hidden. Preview stays in browser memory until you choose Upload.</p>
  <label className="voice-permission"><input type="checkbox" checked={authorized} disabled={locked} onChange={e=>setAuthorized(e.target.checked)}/> Every participant has authorized this visible recording and its local processing. I will keep the recording indicator visible.</label>
  <div className="inline"><label>Spoken language <select value={language} disabled={locked||!!receipt} onChange={e=>setLanguage(e.target.value)}>{[['en','English'],['es','Spanish'],['fr','French'],['de','German'],['ja','Japanese'],['zh','Chinese'],['ko','Korean'],['he','Hebrew']].map(([code,label])=><option key={code} value={code}>{label}</option>)}</select></label>
   <button className="primary" disabled={!authorized||locked} onClick={()=>void start()}>Start microphone</button>{phase==='recording'&&<button onClick={stop}>Stop capture</button>}{(locked||clip)&&<button onClick={()=>discard()}>Cancel / discard local clip</button>}</div>
  {notice&&<p role="status" className="lab-notice">{notice}</p>}{error&&<p role="alert" className="error">{error}</p>}
  {clip&&<div><p>Mono PCM16 WAV · 16 kHz · {clip.samples.toLocaleString()} samples · {clip.bytes.byteLength.toLocaleString()} bytes</p>{url&&<audio controls src={url} preload="metadata" aria-label="Preview local microphone recording"/>}<div className="inline"><button disabled={!authorized||phase!=='ready'||!!receipt} onClick={()=>void uploadClip()}>{phase==='uploading'?'Uploading…':receipt?'Uploaded':'Upload to private vault'}</button>{url&&<a href={url} download="skylee-voice.wav">Download local WAV</a>}</div></div>}
  {receipt&&<details open><summary>Verified upload receipt for voice.append</summary><pre className="result-view">{JSON.stringify(receipt,null,2)}</pre></details>}
  <p className="muted">The backend requires an approved local ASR model digest. A transcript can be wrong; its matching source reminders remain review leads. This control does not capture system or call audio automatically.</p>
 </section>;
}
