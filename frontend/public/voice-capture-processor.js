/* Fixed, same-origin audio worklet. It cannot access the DOM or network. */
class SkyleeVoiceCapture extends AudioWorkletProcessor {
 constructor(){
  super();this.buffer=new Float32Array(4096);this.used=0;this.total=0;this.sequence=0;this.closed=false;
  this.maximum=Math.floor(sampleRate*12);
  this.port.onmessage=event=>{if(event.data?.type==='stop')this.finish();};
 }
 flush(){
  if(!this.used)return;
  const samples=this.buffer.slice(0,this.used);this.port.postMessage({type:'samples',sequence:this.sequence++,samples},[samples.buffer]);this.used=0;
 }
 finish(){
  if(this.closed)return;this.closed=true;this.flush();this.port.postMessage({type:'done',total:this.total,frames:this.sequence});
 }
 process(inputs,outputs){
  for(const output of outputs)for(const channel of output)channel.fill(0);
  if(this.closed)return false;
  const channels=inputs[0];if(!channels?.length)return true;
  const count=channels[0].length;
  if(channels.length>8||count>4096||channels.some(channel=>channel.length!==count)){this.finish();return false;}
  for(let i=0;i<count&&this.total<this.maximum;i++){
   let value=0;for(const channel of channels)value+=channel[i]/channels.length;
   this.buffer[this.used++]=value;this.total++;if(this.used===this.buffer.length)this.flush();
  }
  if(this.total>=this.maximum)this.finish();
  return !this.closed;
 }
}
registerProcessor('skylee-voice-capture',SkyleeVoiceCapture);
