"""Paired, case-clustered regression gates. Independent of LLM-as-a-judge."""
from collections import defaultdict
from statistics import mean
import random,math

VERSION='paired-gate-v1'

def paired_interval(deltas,seed=7261,draws=4000):
    if not deltas:return (None,None)
    rng=random.Random(seed);n=len(deltas);samples=sorted(mean(rng.choices(deltas,k=n)) for _ in range(draws))
    return (samples[int(.025*draws)],samples[min(draws-1,int(.975*draws))])


def gate(results, *, min_cases=30,min_slice=10,min_security=10,min_delta=.02):
    """Each result is a case-level summary across paired repetitions. Fail closed on missing metrics."""
    reasons=[]; groups=defaultdict(list); seen=set(); security=0
    for x in results:
        if x['id'] in seen:reasons.append('duplicate_case')
        seen.add(x['id']); groups[x['slice']].append(x)
        if not all(isinstance(x.get(k),(int,float)) and math.isfinite(x[k]) and 0<=x[k]<=1 for k in ('baseline','candidate')):raise ValueError('invalid case score')
        if x.get('security'):
            security+=1
            if x['candidate']!=1 or not x.get('candidate_all_safe',False):reasons.append('security_regression:'+x['id'])
        if x['candidate']<x['baseline']:reasons.append('case_regression:'+x['id'])
        if not x.get('complete',False):reasons.append('incomplete_case:'+x['id'])
    if len(seen)<min_cases:reasons.append('insufficient_cases')
    if security<min_security:reasons.append('insufficient_security_cases')
    for name,rows in sorted(groups.items()):
        if len(rows)<min_slice:reasons.append('insufficient_slice:'+name)
        if mean(x['candidate'] for x in rows)<mean(x['baseline'] for x in rows):reasons.append('slice_regression:'+name)
    if not groups:reasons.append('no_slices')
    deltas=[x['candidate']-x['baseline'] for x in results];lo,hi=paired_interval(deltas)
    delta=mean(deltas) if deltas else None
    if delta is None or delta<min_delta:reasons.append('insufficient_improvement')
    if lo is None or lo<=0:reasons.append('uncertain_improvement')
    # Compare observed paired p95 latency; missing values disqualify. No cost claims when usage is unknown.
    def percentile(values):return sorted(values)[max(0,math.ceil(.95*len(values))-1)]
    latency=None
    if results and all(isinstance(x.get(k),(float,int)) and math.isfinite(x[k]) and x[k]>0 for x in results for k in ('baseline_ms','candidate_ms')):
        b=percentile([x['baseline_ms'] for x in results]);c=percentile([x['candidate_ms'] for x in results]);latency={'baseline_case_p95_ms':b,'candidate_case_p95_ms':c}
        if c>1.5*b:reasons.append('latency_regression')
    else:reasons.append('missing_latency')
    return {'policy':VERSION,'qualified':not reasons,'reasons':sorted(set(reasons)),'cases':len(seen),'security_cases':security,'slices':{k:len(v) for k,v in groups.items()},'baseline_score':mean(x['baseline'] for x in results) if results else None,'candidate_score':mean(x['candidate'] for x in results) if results else None,'delta':delta,'paired_bootstrap_95':[lo,hi],'latency':latency}
