"""Offline benchmark encryption and signed qualification policy issuance.
Keep the custody key outside the candidate-author and model-serving environment.
"""
import argparse, hashlib, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def seal(data,key):
    if len(data)>16*1024*1024 or len(key)!=32:raise ValueError('Invalid custody input')
    nonce=os.urandom(12); return b'SKYC1'+nonce+AESGCM(key).encrypt(nonce,data,b'Skylee holdout v1')


def unseal(data,key):
    if not data.startswith(b'SKYC1') or len(data)>16*1024*1024+33 or len(data)<33:raise ValueError('Invalid envelope')
    return AESGCM(key).decrypt(data[5:17],data[17:],b'Skylee holdout v1')


def sign_policy(statement,key):
    return {'statement':statement,'signature':Ed25519PrivateKey.from_private_bytes(key).sign(canonical(statement)).hex()}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['seal','unseal','policy']);p.add_argument('input',type=Path);p.add_argument('output',type=Path);p.add_argument('--key',type=Path,required=True);a=p.parse_args()
    key=a.key.read_bytes(); data=a.input.read_bytes()
    out=seal(data,key) if a.mode=='seal' else unseal(data,key) if a.mode=='unseal' else canonical(sign_policy(json.loads(data),key))
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(out)
    print('sha256:',hashlib.sha256(out).hexdigest())

if __name__=='__main__':main()
