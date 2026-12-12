/** Bounded audio framing. No network, microphone permission or persistent state. */
export const VOICE_RATE=16000;
export const VOICE_SECONDS=12;

export function assembleMono(chunks:Float32Array[],sourceRate:number):Float32Array<ArrayBuffer>{
 if(!Number.isInteger(sourceRate)||sourceRate<8000||sourceRate>192000||chunks.length>1000)throw Error('Unsupported capture sample rate or chunk count.');
 let count=0;
 for(const chunk of chunks){if(!(chunk instanceof Float32Array)||chunk.length>4096)throw Error('Invalid capture frame.');count+=chunk.length;}
 if(count<1||count>VOICE_SECONDS*sourceRate)throw Error('Capture must contain audio and last no more than twelve seconds.');
 const output=new Float32Array(count);let offset=0;
 for(const chunk of chunks){for(const value of chunk)if(!Number.isFinite(value))throw Error('Non-finite audio sample.');output.set(chunk,offset);offset+=chunk.length;}
 return output;
}

export function encodePcm16Wav(samples:Float32Array):ArrayBuffer{
 if(!(samples instanceof Float32Array)||samples.length<1||samples.length>VOICE_RATE*VOICE_SECONDS)throw Error('WAV samples exceed the twelve-second policy.');
 const buffer=new ArrayBuffer(44+samples.length*2), view=new DataView(buffer);
 const literal=(offset:number,text:string)=>{for(let i=0;i<text.length;i++)view.setUint8(offset+i,text.charCodeAt(i));};
 literal(0,'RIFF');view.setUint32(4,36+samples.length*2,true);literal(8,'WAVE');literal(12,'fmt ');
 view.setUint32(16,16,true);view.setUint16(20,1,true);view.setUint16(22,1,true);
 view.setUint32(24,VOICE_RATE,true);view.setUint32(28,VOICE_RATE*2,true);view.setUint16(32,2,true);view.setUint16(34,16,true);
 literal(36,'data');view.setUint32(40,samples.length*2,true);
 for(let i=0;i<samples.length;i++){
  if(!Number.isFinite(samples[i]))throw Error('Non-finite audio sample.');
  const value=Math.max(-1,Math.min(1,samples[i]));view.setInt16(44+i*2,Math.round(value*(value<0?32768:32767)),true);
 }
 return buffer;
}

export async function captureToWav(chunks:Float32Array[],sourceRate:number):Promise<{bytes:ArrayBuffer;samples:number;duration_ms:number}>{
 const raw=assembleMono(chunks,sourceRate);
 let samples=raw;
 if(sourceRate!==VOICE_RATE){
  const length=Math.floor(raw.length*VOICE_RATE/sourceRate);
  if(length<1||length>VOICE_RATE*VOICE_SECONDS)throw Error('Resampled duration is invalid.');
  if(typeof OfflineAudioContext==='undefined')throw Error('This browser does not support local audio resampling.');
  const offline=new OfflineAudioContext(1,length,VOICE_RATE),buffer=offline.createBuffer(1,raw.length,sourceRate);
  buffer.copyToChannel(raw,0);const node=offline.createBufferSource();node.buffer=buffer;node.connect(offline.destination);node.start();
  samples=(await offline.startRendering()).getChannelData(0);
 }
 return {bytes:encodePcm16Wav(samples),samples:samples.length,duration_ms:samples.length/16};
}
