"""Record-level envelope encryption; framed authenticated encrypted object format."""
import base64, json, os, struct, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def b64(b): return base64.urlsafe_b64encode(b).decode('ascii')
def un64(s): return base64.urlsafe_b64decode(s)
def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def digest(x): return hashlib.sha256(x).hexdigest()
def context(tenant, owner, resource, purpose): return canonical([str(tenant),str(owner),str(resource),purpose])

class Vault:
    def __init__(self, settings):
        self.key_ref=settings.kms if settings.mode=='production' else 'local-dev-master-v1'
        self.kms=None
        if settings.mode=='production':
            import boto3
            self.kms=boto3.client('kms')
        else:
            self.master=un64(settings.master)
            if len(self.master)!=32: raise ValueError('master must be 256 bits')
    def new_key(self, aad):
        if self.kms:
            r=self.kms.generate_data_key(KeyId=self.key_ref,KeySpec='AES_256',EncryptionContext={'skylee_context_sha256':digest(aad)})
            return r['Plaintext'],r['CiphertextBlob']
        key=os.urandom(32); nonce=os.urandom(12)
        return key,nonce+AESGCM(self.master).encrypt(nonce,key,aad)
    def unwrap(self, wrapped, aad):
        if self.kms: return self.kms.decrypt(CiphertextBlob=wrapped,KeyId=self.key_ref,EncryptionContext={'skylee_context_sha256':digest(aad)})['Plaintext']
        return AESGCM(self.master).decrypt(wrapped[:12],wrapped[12:],aad)
    def seal(self, value, aad):
        key,wrapped=self.new_key(aad); nonce=os.urandom(12)
        return canonical({'v':1,'key_ref':self.key_ref,'wrapped':b64(wrapped),'nonce':b64(nonce),'cipher':b64(AESGCM(key).encrypt(nonce,canonical(value),aad))})
    def open(self, blob, aad):
        item=json.loads(blob)
        if item['v']!=1 or item['key_ref']!=self.key_ref: raise ValueError('unknown envelope key/version')
        key=self.unwrap(un64(item['wrapped']),aad)
        return json.loads(AESGCM(key).decrypt(un64(item['nonce']),un64(item['cipher']),aad))

class ObjectWriter:
    def __init__(self, fp, vault, aad):
        self.fp=fp; self.aad=aad; self.key,wrapped=vault.new_key(aad); self.prefix=os.urandom(8); self.seq=0; self.closed=False
        header=canonical({'v':1,'key_ref':vault.key_ref,'wrapped':b64(wrapped),'prefix':b64(self.prefix)})
        fp.write(b'SKY1'+struct.pack('>I',len(header))+header)
    def write(self,data):
        if self.closed or not 0<len(data)<=1024*1024: raise ValueError('invalid frame')
        self._frame(data,False)
    def _frame(self,data,final):
        n=struct.pack('>I',self.seq); self.seq+=1; flag=b'\x01' if final else b'\x00'
        cipher=AESGCM(self.key).encrypt(self.prefix+n,data,self.aad+n+flag)
        self.fp.write(flag+struct.pack('>I',len(cipher))+cipher)
    def close(self):
        if not self.closed: self._frame(b'',True); self.closed=True; self.fp.flush()

def read_object(fp,vault,aad):
    def exact(n):
        data=fp.read(n)
        if len(data)!=n: raise ValueError('truncated object')
        return data
    if exact(4)!=b'SKY1': raise ValueError('unknown object format')
    size=struct.unpack('>I',exact(4))[0]
    if size>16384: raise ValueError('header too large')
    h=json.loads(exact(size));
    if h['v']!=1 or h['key_ref']!=vault.key_ref: raise ValueError('unknown key/version')
    key=vault.unwrap(un64(h['wrapped']),aad); prefix=un64(h['prefix']); seq=0
    while True:
        flag=exact(1); size=struct.unpack('>I',exact(4))[0]
        if flag not in (b'\x00',b'\x01') or not 16<=size<=1024*1024+16: raise ValueError('invalid frame')
        n=struct.pack('>I',seq); seq+=1
        plaintext=AESGCM(key).decrypt(prefix+n,exact(size),aad+n+flag)
        if flag==b'\x01':
            if plaintext or fp.read(1): raise ValueError('invalid terminal frame')
            return
        yield plaintext
