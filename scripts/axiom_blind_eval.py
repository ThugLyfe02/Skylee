"""Custodian-side blinded evaluation. Separate the key and scoring host from candidates."""
import argparse,json,os
from pathlib import Path
from axiom_custody import canonical,seal,unseal
from hashlib import sha256

LABELS={'supported','contradicted','unknown'}

def split(cases,key):
    if not isinstance(cases,list) or not 1<=len(cases)<=1000:raise ValueError('Invalid corpus')
    public=[]; hidden=[]; ids=set(); prompts=set()
    for c in cases:
        if set(c)!={'id','group','prompt','expected'} or any(not isinstance(c[k],str) or not c[k].strip() for k in c) or c['expected'] not in LABELS or len(c['prompt'])>16000 or c['id'] in ids or c['prompt'].strip().casefold() in prompts:raise ValueError('Invalid or duplicated case')
        ids.add(c['id']);prompts.add(c['prompt'].strip().casefold())
        public.append({'id':c['id'],'prompt':c['prompt']});hidden.append({k:c[k] for k in ('id','group','expected')})
    bundle={'format':'skylee-blind-v1','cases':public};commit=sha256(canonical(bundle)).hexdigest()
    return bundle,seal(canonical({'public_sha256':commit,'labels':hidden}),key)

def score(bundle,envelope,key,predictions):
    hidden=json.loads(unseal(envelope,key));commit=sha256(canonical(bundle)).hexdigest()
    if hidden['public_sha256']!=commit:raise ValueError('Public benchmark changed')
    if not isinstance(predictions,list) or len(predictions)>1000:raise ValueError('Invalid predictions')
    pred={}; expected={x['id'] for x in hidden['labels']}
    for p in predictions:
        if set(p)!={'id','label'} or p['id'] not in expected or p['id'] in pred:raise ValueError('Invalid prediction ID')
        pred[p['id']]=p['label']
    groups={}; correct=0
    for c in hidden['labels']:
        ok=pred.get(c['id'])==c['expected'];correct+=ok;groups.setdefault(c['group'],[]).append(ok)
    return {'public_sha256':commit,'cases':len(expected),'correct':correct,'missing':len(expected-set(pred)),'groups':len(groups),'passing_groups':sum(all(g) for g in groups.values()),'production_authority':False}

def write(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(data)

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    for mode in ('split','score'):
        a=sub.add_parser(mode);a.add_argument('--key',type=Path,required=True);a.add_argument('--public',type=Path,required=True);a.add_argument('--sealed',type=Path,required=True);a.add_argument('--input',type=Path,required=True)
    a=p.parse_args();key=a.key.read_bytes();data=json.loads(a.input.read_bytes())
    if a.mode=='split':
        public,sealed=split(data,key);write(a.sealed,sealed);write(a.public,canonical(public))
    else:print(json.dumps(score(json.loads(a.public.read_bytes()),a.sealed.read_bytes(),key,data)))
if __name__=='__main__':main()
