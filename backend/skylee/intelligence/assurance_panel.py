"""Exact evidence and signed reviewer bindings; no inference of semantic truth."""
from __future__ import annotations
import math
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .qualification_runtime import canonical,digest,tribunal


def verify_panel(claim, evidence, receipts, reviewers, *, author, now, quorum=2):
    """reviewers: trusted enrollment map of reviewer -> raw public key bytes.
    All panel members review the SAME claim and evidence snapshot. No self-enrollment.
    """
    if not isinstance(claim,str) or not claim.strip() or len(claim)>8000:raise ValueError('Invalid claim')
    if not isinstance(evidence,dict) or not evidence or len(evidence)>64 or any(not isinstance(k,str) or not k or not isinstance(v,str) or not v or len(v)>64000 for k,v in evidence.items()):raise ValueError('Invalid evidence')
    if not 2<=quorum<=16 or not 0<=len(receipts)<=16 or not math.isfinite(now):raise ValueError('Invalid panel')
    if len(set(reviewers.values()))!=len(reviewers):raise ValueError('Reviewer keys must be distinct')
    claim_hash=digest(claim); evidence_hash=digest(evidence); seen=set(); verdicts=[]
    for receipt in receipts:
        if set(receipt)!={'statement','signature'}:raise ValueError('Invalid envelope')
        s=receipt['statement']
        if set(s)!={'version','reviewer','author','claim_sha256','evidence_sha256','label','citation','quote','issued_at','expires_at'} or type(s['version']) is not int or s['version']!=1:raise ValueError('Invalid statement')
        r=s['reviewer']; label=s['label']; i,e=s['issued_at'],s['expires_at']
        if r==author or r in seen or r not in reviewers or s['author']!=author or s['claim_sha256']!=claim_hash or s['evidence_sha256']!=evidence_hash:raise ValueError('Binding mismatch')
        if type(i) is not int or type(e) is not int or not i<=now<e or not 0<e-i<=86400:raise ValueError('Expired or invalid receipt')
        if label not in ('supported','contradicted','unknown'):raise ValueError('Unknown label')
        quote=s['quote']; citation=s['citation']
        if label!='unknown' or citation is not None or quote is not None:
            if not isinstance(quote,str) or not quote.strip() or len(quote)>2000 or not isinstance(citation,str) or citation not in evidence or quote not in evidence[citation]:raise ValueError('Evidence anchor invalid')
        Ed25519PublicKey.from_public_bytes(reviewers[r]).verify(bytes.fromhex(receipt['signature']),canonical(s))
        seen.add(r); verdicts.append({'verifier':r,'label':label})
    state=tribunal(verdicts,quorum)
    return {'state':state,'claim_sha256':claim_hash,'evidence_sha256':evidence_hash,'reviewers':sorted(seen),'production_authority':False,'scope':'Signed human or service reviewer judgments with exact source anchors; not proof of entailment or independence.'}


def allocate_measured(candidates,budget):
    """Conservative 0/1 resource allocation using paired measured utility lower bounds.
    Costs are integer budget units; utility is integer millionths of a unit.
    No production exploration or automatic policy activation.
    """
    if type(budget) is not int or not 0<=budget<=10000 or len(candidates)>64:raise ValueError('Invalid budget')
    seen=set(); items=[]
    for c in candidates:
        if set(c)!={'id','cost','paired_deltas','critical_errors'} or not isinstance(c['id'],str) or not c['id'] or c['id'] in seen:raise ValueError('Invalid candidate')
        seen.add(c['id']); cost=c['cost']; ds=c['paired_deltas']; errors=c['critical_errors']
        if type(cost) is not int or cost<=0 or type(errors) is not int or errors<0 or not isinstance(ds,list) or not 1<=len(ds)<=1000 or any(type(x) not in (int,float) or not math.isfinite(x) or not -1<=x<=1 for x in ds):raise ValueError('Invalid measurements')
        # One-sided Hoeffding bound with Bonferroni correction across candidates.
        lower=sum(ds)/len(ds)-math.sqrt(2*math.log(max(1,len(candidates))/.05)/len(ds))
        if len(ds)>=30 and not errors and lower>0:items.append((c['id'],cost,int(lower*1e6)))
    dp={0:(0,())}
    for key,cost,value in sorted(items):
        for spent,(score,ids) in list(dp.items()):
            if spent+cost>budget:continue
            candidate=(score+value,ids+(key,)); old=dp.get(spent+cost)
            if old is None or candidate[0]>old[0] or (candidate[0]==old[0] and candidate[1]<old[1]):dp[spent+cost]=candidate
    spent,(score,ids)=min(dp.items(),key=lambda v:(-v[1][0],v[0],v[1][1]))
    return {'selected':list(ids),'spent':spent,'lower_bound_utility_units':score,'production_authority':False,'scope':'Declared independent bounded paired deltas, additive utility assumption; correlations and interactions not estimated.'}
