"""Content-addressed, offline experiment registry; commits are not trusted timestamps."""
import argparse, hashlib, json, math, os
from pathlib import Path


def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()


def register(root,record):
    raw=canonical(record)
    if len(raw)>2_000_000:raise ValueError('Record too large')
    key=hashlib.sha256(raw).hexdigest();root.mkdir(parents=True,exist_ok=True);path=root/(key+'.json')
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    except FileExistsError:
        if path.read_bytes()!=raw:raise ValueError('Existing record mismatch')
    return key


def read(root,key):
    if len(key)!=64 or any(c not in '0123456789abcdef' for c in key):raise ValueError('Invalid key')
    raw=(root/(key+'.json')).read_bytes()
    if len(raw)>2_000_000 or hashlib.sha256(raw).hexdigest()!=key:raise ValueError('Record integrity failure')
    return json.loads(raw)


def evaluate(plan, outcomes):
    """Matched independent groups; report empirical deltas and observed resource costs."""
    if set(plan)!={'hypothesis','groups','baseline','candidate','minimum_delta'} or not isinstance(plan['hypothesis'],str) or not plan['hypothesis']:raise ValueError('Invalid experiment plan')
    groups=plan['groups'];b=plan['baseline'];c=plan['candidate'];threshold=plan['minimum_delta']
    if not isinstance(groups,list) or not 1<=len(groups)<=1000 or any(not isinstance(g,str) or not g for g in groups) or len(set(groups))!=len(groups) or b==c or type(threshold) not in (float,int) or not 0<=threshold<=1:raise ValueError('Invalid design')
    if any(not isinstance(x,str) or len(x)!=64 or any(y not in '0123456789abcdef' for y in x) for x in (b,c)):raise ValueError('Invalid candidate digest')
    by={}
    for o in outcomes:
        if set(o)!={'group','arm','correct','critical','cost'} or o['group'] not in groups or o['arm'] not in (b,c) or type(o['correct']) is not bool or type(o['critical']) is not bool or type(o['cost']) not in (int,float) or not math.isfinite(o['cost']) or not 0<=o['cost']<=1e12:raise ValueError('Invalid outcome')
        k=(o['group'],o['arm'])
        if k in by:raise ValueError('Repeated outcome')
        by[k]=o
    if len(by)!=2*len(groups):raise ValueError('Incomplete matched outcomes')
    wins=losses=critical=0;cost_delta=0
    for g in groups:
        x,y=by[g,b],by[g,c];wins+=not x['correct'] and y['correct'];losses+=x['correct'] and not y['correct'];critical+=y['critical'] and not y['correct'];cost_delta+=y['cost']-x['cost']
    delta=(wins-losses)/len(groups);n=wins+losses
    p=min(1,2*sum(math.comb(n,k) for k in range(min(wins,losses)+1))/2**n) if n else 1
    return {'plan_sha256':digest(plan),'outcomes_sha256':digest(outcomes),'groups':len(groups),'wins':wins,'losses':losses,'critical_errors':critical,'delta':delta,'paired_p':p,'mean_cost_delta':cost_delta/len(groups),'screen_pass':len(groups)>=30 and not losses and not critical and delta>=threshold and p<=.05,'production_authority':False,'scope':'Declared paired outcomes; not independent proof of execution or causal identification.'}


def failure_case(source, expected, actual):
    if not isinstance(source,str) or not source or len(source)>16000 or not all(isinstance(x,str) and x for x in (expected,actual)) or expected==actual:raise ValueError('Invalid failure candidate')
    return {'source_sha256':hashlib.sha256(source.encode()).hexdigest(),'expected':expected,'actual':actual,'partition':'development','review_required':True}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('registry',type=Path);p.add_argument('plan',type=Path);p.add_argument('outcomes',type=Path);a=p.parse_args();plan=json.loads(a.plan.read_text());outcomes=json.loads(a.outcomes.read_text());result=evaluate(plan,outcomes);print(register(a.registry,{'plan':plan,'outcomes':outcomes,'result':result}))

if __name__=='__main__':main()
