"""Validate resolved pins and emit a CycloneDX 1.6 dependency inventory.

The inventory covers the Python CPU lock, optional crypto lock and npm lock,
not model weights, base images, OS packages, live installation state or an
independent vulnerability review.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import quote
from uuid import uuid4


def normalized(name):
    return re.sub(r'[-_.]+','-',name).lower()


def python_components(path):
    entries=[];current=None
    for line in path.read_text().splitlines():
        if not line or line.lstrip().startswith('#') or line.startswith('--'):
            continue
        if not line.startswith((' ','\t')):
            match=re.fullmatch(r'([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;\\]+)(?:\s*;\s*(.*?))?\s*\\?',line)
            if not match:raise ValueError('Expected an exact version pin: '+line)
            current={'name':normalized(match[1]),'version':match[2],'hashes':[],'marker':(match[3] or '').rstrip(' \\')}
            entries.append(current)
        elif '--hash=' in line:
            if current is None:raise ValueError('Hash before package pin')
            match=re.fullmatch(r'\s*--hash=sha256:([0-9a-f]{64})\s*\\?',line)
            if not match:raise ValueError('Malformed lock hash')
            current['hashes'].append(match[1])
        else:raise ValueError('Unexpected continuation in dependency lock')
    if not entries or any(not entry['hashes'] for entry in entries):
        raise ValueError('Every resolved Python package requires a distribution hash')
    components={}
    for entry in entries:
        purl='pkg:pypi/'+entry['name']+'@'+quote(entry['version'],safe='')
        properties=[{'name':'skylee:lock','value':str(path)},
                    {'name':'skylee:distribution-sha256-count','value':str(len(entry['hashes']))}]
        if entry['marker']:properties.append({'name':'skylee:environment-marker','value':entry['marker']})
        components[purl]={'type':'library','bom-ref':purl,'name':entry['name'],'version':entry['version'],
                          'purl':purl,'properties':properties}
    return components


def npm_components(path):
    locked=json.loads(path.read_text())
    if locked.get('lockfileVersion')!=3:raise ValueError('Expected npm lockfile version 3')
    components={}
    for location,entry in locked['packages'].items():
        if not location:continue
        name=entry.get('name') or location.rsplit('node_modules/',1)[1]
        version=entry.get('version');integrity=entry.get('integrity')
        if not version or not integrity:raise ValueError('Unpinned npm package: '+location)
        algorithm,encoded=integrity.split('-',1)
        if algorithm not in ('sha256','sha384','sha512'):raise ValueError('Unsupported npm integrity algorithm')
        raw=base64.b64decode(encoded,validate=True)
        if len(raw)!=int(algorithm[3:])//8:raise ValueError('Invalid npm integrity length')
        purl='pkg:npm/'+quote(name,safe='/')+'@'+quote(version,safe='')
        components[purl]={'type':'library','bom-ref':purl,'name':name,'version':version,'purl':purl,
            'hashes':[{'alg':'SHA-'+algorithm[3:],'content':raw.hex()}],
            'properties':[{'name':'skylee:lock','value':str(path)},
                          {'name':'skylee:development-only','value':str(bool(entry.get('dev'))).lower()},
                          {'name':'skylee:optional','value':str(bool(entry.get('optional'))).lower()}]}
    return components


def build(root):
    python_lock=Path('backend/requirements.lock');npm_lock=Path('frontend/package-lock.json')
    crypto_lock=Path('requirements-crypto.lock')
    py=python_components(root/python_lock);npm=npm_components(root/npm_lock)
    crypto=python_components(root/crypto_lock)
    for component in crypto.values():
        component['properties'].append({'name':'skylee:optional-profile','value':'experimental-crypto'})
    backend_names={value['name'] for value in py.values()}
    for line in (root/'backend/requirements.txt').read_text().splitlines():
        if line and not line.startswith('#'):
            name=normalized(re.match(r'[A-Za-z0-9_.-]+',line)[0])
            if name not in backend_names:raise ValueError('Direct requirement missing from lock: '+name)
    torch=[value for value in py.values() if value['name']=='torch']
    if len(torch)!=1 or not torch[0]['version'].endswith('+cpu') or any(name.startswith('nvidia-') for name in backend_names):
        raise ValueError('The default backend lock must retain a CPU torch build')
    if set(py).intersection(crypto):
        raise ValueError('Optional crypto lock must contain only additions to the core lock')
    components=sorted([*py.values(),*crypto.values(),*npm.values()],key=lambda row:row['bom-ref'])
    # Source paths are repository-relative in the delivered inventory.
    for item in components:
        for prop in item['properties']:
            if prop['name']=='skylee:lock':prop['value']=str(Path(prop['value']).relative_to(root))
    version=json.loads((root/'frontend/package.json').read_text())['version']
    properties=[{'name':'skylee:scope','value':'Resolved Python CPU, optional crypto and npm dependencies only; not an installed-runtime or vulnerability attestation'},
        {'name':'skylee:python-target','value':'CPython 3.12 Linux x86_64 glibc CPU'}]
    for relative in (python_lock,crypto_lock,npm_lock):
        properties.append({'name':'skylee:lock-sha256:'+str(relative),
                           'value':hashlib.sha256((root/relative).read_bytes()).hexdigest()})
    return {'bomFormat':'CycloneDX','specVersion':'1.6','serialNumber':'urn:uuid:'+str(uuid4()),'version':1,
        'metadata':{'timestamp':datetime.now(timezone.utc).isoformat().replace('+00:00','Z'),
                    'component':{'type':'application','name':'Skylee','version':version},'properties':properties},
        'components':components}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output',type=Path,default=Path('docs/dependency_sbom.cdx.json'))
    args=parser.parse_args();root=args.root.resolve();document=build(root)
    output=args.output if args.output.is_absolute() else root/args.output
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(document,indent=2)+'\n')
    print(json.dumps({'output':str(output),'components':len(document['components']),'scope':'resolved_dependencies'}))


if __name__=='__main__':main()
