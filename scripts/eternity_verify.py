"""Read-only offline verification of restored component trees. No key bytes exported.
Manifest must be trusted independently; never accept the manifest from the restored tree.
This verifies bytes, not database service semantics or key decryptability.
"""
import argparse
import json
import os
from aegis_restore import verify

KINDS={'database','objects','keys','configuration'}

def verify_components(root,manifest):
    if not isinstance(manifest,dict) or set(manifest)!=KINDS:raise ValueError('All four components required')
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    reports={}
    try:
        for name in sorted(KINDS):
            try:
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=rootfd)
                try:reports[name]=verify(fd,manifest[name])
                finally:os.close(fd)
            except (OSError,ValueError) as exc:reports[name]={'all_expected_verified':False,'reason':str(exc)}
    finally:os.close(rootfd)
    return {'components':reports,'all_expected_bytes_verified':all(x['all_expected_verified'] for x in reports.values()),'service_recovery_verified':False,'key_decryptability_verified':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('root');p.add_argument('trusted_manifest');a=p.parse_args()
    with open(a.trusted_manifest,encoding='utf-8') as f:m=json.load(f)
    r=verify_components(a.root,m);print(json.dumps(r,indent=2));raise SystemExit(0 if r['all_expected_bytes_verified'] else 1)
