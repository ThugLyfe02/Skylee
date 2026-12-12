"""Consented waveform quality diagnostics, not a voice biometric or lie detector."""
from __future__ import annotations
import io,wave,math
import numpy as np
from .voice import wav_details

def analyze(data:bytes,frame_ms:int):
    if type(frame_ms) is not int or not 100<=frame_ms<=1000:raise ValueError('Frame length must be 100..1000 ms')
    metadata=wav_details(data)
    with wave.open(io.BytesIO(data),'rb') as stream:raw=np.frombuffer(stream.readframes(metadata['samples']),dtype='<i2')
    n=frame_ms*16; rows=[]
    for start in range(0,len(raw),n):
        frame=raw[start:start+n];x=frame.astype(np.float64)/32768; rms=float(np.sqrt(np.mean(x*x)));peak=float(np.max(np.abs(x)));clipped=int(np.count_nonzero((frame==-32768)|(frame==32767)))
        spectrum=np.abs(np.fft.rfft(x*np.hanning(len(x)))) if len(x)>1 else np.zeros(1);total=float(spectrum.sum()); centroid=float(np.fft.rfftfreq(len(x),1/16000)@spectrum/total) if total>1e-12 else None
        rows.append({'start_ms':start/16,'end_ms':(start+len(frame))/16,'rms_dbfs':20*math.log10(rms) if rms else None,'peak_dbfs':20*math.log10(peak) if peak else None,'clipped_samples':clipped,'spectral_centroid_hz':centroid,'near_silence':rms<.001})
    return {'audio':metadata,'frame_ms':frame_ms,'frames':rows,'total_clipped_samples':sum(r['clipped_samples'] for r in rows),'near_silence_frames':sum(r['near_silence'] for r in rows),'scope':'Signal-quality measurements of a consented PCM recording only. No identity, stress, deception, mental state or intent inference.'}
