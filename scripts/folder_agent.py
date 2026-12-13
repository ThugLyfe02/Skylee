#!/usr/bin/env python3
"""Opt-in folder upload agent and non-overwriting verified-artifact downloader.

No clipboard, keyboard, background OS surveillance or arbitrary file discovery.
Requires httpx. Non-loopback servers require HTTPS and mutually authenticated TLS.
"""
from __future__ import annotations
import argparse,base64,hashlib,json,mimetypes,os,ssl,stat,time
from pathlib import Path
from urllib.parse import urlsplit
import httpx

LIMIT=50*1024*1024
EXTENSIONS={'.txt','.md','.csv','.pdf','.docx','.xlsx','.png','.jpg','.jpeg','.wav','.mp3'}

def open_directory(path):
    path=Path(path).absolute()
    if '..' in path.parts:raise ValueError('Parent traversal is forbidden')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd
    except BaseException:
        os.close(fd);raise

def read_under(root:Path,relative:Path):
    parts=relative.parts
    if relative.is_absolute() or not parts or any(x in ('','.','..') or x.startswith('.') for x in parts):raise ValueError('Hidden or escaping path')
    directory=open_directory(root)
    try:
        for part in parts[:-1]:
            following=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            os.close(directory);directory=following
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size>LIMIT:raise ValueError('Regular file <=50 MiB required')
            data=bytearray()
            while block:=os.read(fd,65536):
                data.extend(block)
                if len(data)>LIMIT:raise ValueError('File grew beyond upload limit')
            after=os.fstat(fd)
            if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('File changed during capture')
            return bytes(data)
        finally:os.close(fd)
    finally:os.close(directory)

def client(args):
    endpoint=urlsplit(args.api)
    if endpoint.username or endpoint.password or endpoint.query or endpoint.fragment or endpoint.path not in ('','/'):
        raise ValueError('Supply a server origin without credentials, path, or query')
    local=endpoint.hostname in ('127.0.0.1','localhost','::1')
    if not local and (endpoint.scheme!='https' or not all((args.cert,args.key,args.ca))):
        raise ValueError('Remote folder sync requires HTTPS, client certificate, key and CA')
    if endpoint.scheme not in ('http','https'):raise ValueError('Invalid server scheme')
    token_path=Path(args.token_file).absolute();parent=open_directory(token_path.parent)
    try:
        fd=os.open(token_path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077:raise ValueError('Token file must be a private regular file (mode 0600)')
            token=os.read(fd,16385).decode().strip()
        finally:os.close(fd)
    finally:os.close(parent)
    if len(token)>16384 or not token:raise ValueError('Invalid token file')
    tls=ssl.create_default_context(cafile=args.ca)
    if args.cert:tls.load_cert_chain(args.cert,args.key)
    return httpx.Client(base_url=args.api.rstrip('/'),headers={'Authorization':'Bearer '+token},
                        verify=tls,follow_redirects=False,trust_env=False,timeout=60)

def check_consent(http):
    response=http.get('/v1/sovereign/consents');response.raise_for_status()
    if not any(x['scope']=='desktop_sync' and x['enabled'] for x in response.json()['consents']):
        raise PermissionError('Enable desktop_sync consent in Sovereign Lab before running this agent')

def write_exclusive(path,data):
    path=Path(path).absolute();parent=open_directory(path.parent)
    try:
        fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        with os.fdopen(fd,'wb') as out:out.write(data)
    finally:os.close(parent)

def watch(args,http):
    root=Path(args.root).absolute()
    if root.is_symlink() or not root.is_dir() or root.resolve()!=root:raise ValueError('Root must be an explicit directory without symlink ancestors')
    state_path=Path(args.state).absolute()
    if state_path==root or root in state_path.parents:raise ValueError('State file must be outside the watched folder')
    if state_path.is_symlink():raise ValueError('State file cannot be a symlink')
    state=json.loads(state_path.read_text()) if state_path.exists() else {}
    identity=http.get('/v1/me');identity.raise_for_status();who=identity.json()
    binding={'root':str(root),'tenant':who['tenant_id'],'owner':who['user_id'],'api':args.api}
    if state and state.get('binding')!=binding:raise ValueError('State file belongs to another root/account/server')
    state.setdefault('binding',binding);state.setdefault('files',{})
    print('Watching only the configured folder. Changed files are appended as new encrypted vault versions.')
    while True:
        check_consent(http)
        for directory,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=[d for d in dirs if not d.startswith('.') and not (Path(directory)/d).is_symlink()]
            for name in sorted(files):
                path=Path(directory)/name
                if name.startswith('.') or path.suffix.lower() not in EXTENSIONS or path.is_symlink():continue
                relative=path.relative_to(root)
                try:data=read_under(root,relative)
                except (ValueError,OSError):continue
                sha=hashlib.sha256(data).hexdigest();key=str(relative)
                if state['files'].get(key,{}).get('sha256')==sha:continue
                check_consent(http)
                mime='text/plain' if path.suffix.lower()=='.md' else mimetypes.guess_type(name)[0] or 'application/octet-stream'
                from urllib.parse import quote
                response=http.post('/v1/files',content=data,headers={'Content-Type':mime,'X-Filename':quote(name,safe='')});response.raise_for_status()
                value=response.json();state['files'][key]={'sha256':sha,'file_id':value['file_id']}
                tmp=state_path.with_name(state_path.name+'.new-'+os.urandom(6).hex())
                write_exclusive(tmp,json.dumps(state,sort_keys=True).encode());os.replace(tmp,state_path)
                print('Uploaded a changed file; vault ID',value['file_id'])
        if args.once:return
        time.sleep(args.interval)

def download(args,http):
    check_consent(http)
    response=http.get('/v1/sovereign/records/'+args.record_id);response.raise_for_status()
    record=response.json()
    if record['kind']!='execution_result':raise ValueError('Only isolated execution artifacts can be downloaded')
    result=record['payload']['result']
    if result['status']!='completed':raise ValueError('Execution was not successful')
    candidates=[x for x in result['artifacts'] if x['path']==args.artifact]
    if len(candidates)!=1:raise ValueError('Artifact not found')
    artifact=candidates[0];data=base64.b64decode(artifact['content_base64'],validate=True)
    if hashlib.sha256(data).hexdigest()!=artifact['sha256']:raise ValueError('Artifact digest mismatch')
    output=Path(args.output).absolute()
    if output.parent.resolve()!=output.parent:raise ValueError('Output parent must not use symlinks')
    write_exclusive(output,data)
    print('Saved verified artifact bytes without overwriting an existing file:',output)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api',required=True);parser.add_argument('--token-file',required=True)
    parser.add_argument('--cert');parser.add_argument('--key');parser.add_argument('--ca')
    commands=parser.add_subparsers(dest='command',required=True)
    w=commands.add_parser('watch');w.add_argument('--root',required=True);w.add_argument('--state',required=True);w.add_argument('--once',action='store_true');w.add_argument('--interval',type=int,choices=range(3,301),default=10)
    d=commands.add_parser('download');d.add_argument('--record-id',required=True);d.add_argument('--artifact',required=True);d.add_argument('--output',required=True)
    args=parser.parse_args()
    with client(args) as http:
        (watch if args.command=='watch' else download)(args,http)
if __name__=='__main__':main()
