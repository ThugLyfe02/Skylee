"""Pin the shipped artifact script in the parent console CSP; --check is a CI gate."""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
from pathlib import Path
import re


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    root=Path(__file__).resolve().parents[1]
    runtime=root/'backend/skylee/sovereign/artifact_runtime.js'
    nginx=root/'frontend/nginx.conf'
    expected=base64.b64encode(hashlib.sha256(runtime.read_bytes()).digest()).decode()
    spatial=root/'backend/skylee/sovereign/spatial.py'
    assignments=[node for node in ast.parse(spatial.read_text()).body if isinstance(node,ast.Assign)
                 and any(isinstance(t,ast.Name) and t.id=='RUNTIME' for t in node.targets)]
    if len(assignments)!=1:raise SystemExit('Expected one fixed spatial runtime literal')
    spatial_runtime=ast.literal_eval(assignments[0].value)
    spatial_hash=base64.b64encode(hashlib.sha256(spatial_runtime.encode()).digest()).decode()
    text=nginx.read_text()
    pattern=r"script-src 'self'(?: 'sha256-[A-Za-z0-9+/=]+')+;"
    matches=re.findall(pattern,text)
    if len(matches)!=1:raise SystemExit('Expected one pinned artifact script in the console CSP')
    value="script-src 'self' 'sha256-"+expected+"' 'sha256-"+spatial_hash+"';"
    if args.check:
        if matches[0]!=value:raise SystemExit('Artifact runtime and console CSP differ; run scripts/sync_artifact_csp.py')
        print('Artifact script CSP matches the shipped runtime.')
    else:
        nginx.write_text(re.sub(pattern,lambda _:value,text))
        print('Updated the console artifact script CSP.')


if __name__=='__main__':main()
