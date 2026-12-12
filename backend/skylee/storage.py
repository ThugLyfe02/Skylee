import asyncio, hashlib, tempfile
import boto3
from botocore.config import Config
from .crypto import ObjectWriter, read_object,context

class Storage:
    def __init__(self,s,vault):
        self.s=s; self.vault=vault; self.client=boto3.client('s3',endpoint_url=s.s3_endpoint,config=Config(signature_version='s3v4',connect_timeout=5,read_timeout=60,s3={'addressing_style':'path'}))
    async def upload(self,request,tenant,owner,file_id):
        key=f'{tenant}/{owner}/{file_id}.sky'; aad=context(tenant,owner,file_id,'file'); h=hashlib.sha256(); size=0
        # Only encrypted frames are written to a spool; plaintext request chunks are never written to disk.
        with tempfile.TemporaryFile() as fp:
            writer=await asyncio.to_thread(ObjectWriter,fp,self.vault,aad)
            async for part in request.stream():
                size+=len(part)
                if size>self.s.upload_max: raise ValueError('File too large')
                h.update(part)
                for start in range(0,len(part),1024*1024): writer.write(part[start:start+1024*1024])
            if not size: raise ValueError('Empty file')
            writer.close(); fp.seek(0)
            extra={'ContentType':'application/octet-stream'}
            if self.s.s3_kms: extra.update(ServerSideEncryption='aws:kms',SSEKMSKeyId=self.s.s3_kms)
            await asyncio.to_thread(self.client.upload_fileobj,fp,self.s.bucket,key,ExtraArgs=extra)
        return key,size,h.hexdigest()
    def download(self,row):
        body=self.client.get_object(Bucket=self.s.bucket,Key=row['object_key'])['Body']; h=hashlib.sha256(); out=bytearray()
        try:
            for b in read_object(body,self.vault,context(row['tenant_id'],row['owner_id'],row['id'],'file')):
                out.extend(b); h.update(b)
                if len(out)>self.s.upload_max: raise ValueError('object exceeds policy')
            if h.hexdigest()!=row['sha256'] or len(out)!=row['size_bytes']: raise ValueError('object digest mismatch')
            return bytes(out)
        finally: body.close()
    async def remove(self,key): await asyncio.to_thread(self.client.delete_object,Bucket=self.s.bucket,Key=key)
