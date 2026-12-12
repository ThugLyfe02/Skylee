"""Verify a local restored tree against an independently retained trusted manifest.
POSIX only. No symlink traversal; no extraction, modification, or network access.
"""
import argparse
import hashlib
import json
import os
import stat
from pathlib import PurePosixPath


def verify(root, manifest):
    if not isinstance(manifest,list) or not 1<=len(manifest)<=100000:raise ValueError('Invalid manifest size')
    expected={}
    for row in manifest:
        if not isinstance(row,dict) or set(row)!={'path','sha256'}:raise ValueError('Invalid manifest entry')
        p,d=row['path'],row['sha256']
        if not isinstance(p,str) or len(p)>4096 or any(v in ('','.','..') for v in p.split('/')) or '\\' in p or '\x00' in p or p in expected:raise ValueError('Unsafe or duplicate path')
        if not isinstance(d,str) or len(d)!=64 or any(c not in '0123456789abcdef' for c in d):raise ValueError('Invalid digest')
        expected[p]=d
    rootfd=os.dup(root) if isinstance(root,int) else os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    if not stat.S_ISDIR(os.fstat(rootfd).st_mode):
        os.close(rootfd);raise ValueError('Root must be directory')
    failed=[]; verified=0
    try:
        for path,digest in sorted(expected.items()):
            fd=os.dup(rootfd)
            try:
                parts=PurePosixPath(path).parts
                for part in parts[:-1]:
                    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=child
                leaf=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                try:
                    before=os.fstat(leaf)
                    if not stat.S_ISREG(before.st_mode):raise ValueError('Not a regular file')
                    h=hashlib.sha256()
                    remaining=before.st_size
                    while remaining:
                        data=os.read(leaf,min(remaining,1024*1024))
                        if not data:raise ValueError('File truncated')
                        h.update(data);remaining-=len(data)
                    if os.read(leaf,1):raise ValueError('File grew')
                    after=os.fstat(leaf)
                    if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError('File changed during verification')
                    if h.hexdigest()!=digest:raise ValueError('Digest mismatch')
                    verified+=1
                finally:os.close(leaf)
            except (OSError,ValueError) as exc:failed.append({'path':path,'reason':str(exc)})
            finally:os.close(fd)
    finally:os.close(rootfd)
    return {'verified':verified,'expected':len(expected),'failed':failed,'all_expected_verified':not failed,'scope':'Expected file bytes only; not database recoverability, manifest authenticity, or absence of extra files.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('manifest');a=p.parse_args()
    with open(a.manifest,encoding='utf-8') as f:manifest=json.load(f)
    result=verify(a.root,manifest);print(json.dumps(result,indent=2));raise SystemExit(0 if result['all_expected_verified'] else 1)
