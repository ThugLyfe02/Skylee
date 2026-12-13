"""Conservative final-review contract for AXIOM inference.

A model finding is an advisory hypothesis, even when its text anchor is exact.
The strict gate can stop publication; it cannot certify correctness.
"""
from __future__ import annotations
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

CITATION = re.compile(r'\[(?:Record|Rule):[^\]\r\n]{1,120}\]|\[[A-Za-z0-9_-]{1,80}:\d{1,8}:\d{1,8}\]')

def citation_identifiers(answer):
    if not isinstance(answer,str) or not answer.strip() or len(answer)>64000:
        raise ValueError('Analysis answer is empty or exceeds its limit')
    return set(CITATION.findall(answer))

class Finding(BaseModel):
    model_config=ConfigDict(extra='forbid')
    answer_offset:int|None=Field(default=None,strict=True,ge=0,le=64000)
    answer_quote:str=Field(min_length=1,max_length=500)
    category:Literal['unsupported','contradiction','omission','calculation','constraint']
    severity:Literal['material','advisory']
    issue:str=Field(min_length=1,max_length=500)
    falsification_test:str=Field(min_length=1,max_length=500)
    citation:str|None=Field(default=None,max_length=140)
    evidence_quote:str|None=Field(default=None,min_length=1,max_length=500)
    @model_validator(mode='after')
    def evidence_pair(self):
        if (self.citation is None)!=(self.evidence_quote is None): raise ValueError('Citation and quotation must be supplied together')
        if not self.answer_quote.strip() or not self.issue.strip() or not self.falsification_test.strip(): raise ValueError('Empty finding')
        if self.evidence_quote is not None and not self.evidence_quote.strip(): raise ValueError('Empty evidence quotation')
        if self.category=='contradiction' and self.citation is None: raise ValueError('A claimed contradiction requires an evidence anchor; classify untested claims as unsupported')
        return self

class Audit(BaseModel):
    model_config=ConfigDict(extra='forbid')
    findings:list[Finding]=Field(max_length=8)

class AxiomReviewRejected(ValueError):
    """A material reviewer finding prevents publication; no private text in errors."""


def verify_audit(raw:str, answer:str, evidence:dict[str,list[str]]) -> dict:
    if len(raw.encode())>16000: raise ValueError('Review exceeds byte budget')
    def unique_object(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError('Duplicate JSON key in AXIOM audit')
            result[k]=v
        return result
    audit=Audit.model_validate(json.loads(raw,object_pairs_hook=unique_object))
    seen=set(); rows=[]
    for f in audit.findings:
        offset=f.answer_offset
        if offset is None:
            offset=answer.find(f.answer_quote)
            if offset<0 or answer.find(f.answer_quote,offset+1)>=0:raise ValueError('Reviewer quote absent or ambiguous; supply an exact offset')
        if answer[offset:offset+len(f.answer_quote)]!=f.answer_quote:
            raise ValueError('Reviewer invented an answer quotation')
        key=(offset,f.answer_quote,f.category)
        if key in seen: raise ValueError('Duplicate reviewer finding')
        seen.add(key)
        if f.citation is not None and not any(f.evidence_quote in span for span in evidence.get(f.citation,[])):
            raise ValueError('Reviewer invented an evidence quotation or citation')
        rows.append({**f.model_dump(), 'answer_offset':offset, 'answer_anchor_checked':True,'evidence_anchor_checked':f.citation is not None,'claim_entailment_proven':False})
    material=sum(f.severity=='material' for f in audit.findings)
    from .axiom_hardening import structured_claim_gate
    claims=structured_claim_gate(answer,evidence)
    return {'findings':rows,'material_findings':material,'structured_claims':claims,'passed':material==0 and claims['passed'],'scope':'Model-based final audit with exact text anchors; a pass is not proof of factual correctness or reviewer independence.'}


def quote_map(rows):
    result={}
    for row in rows:
        if not isinstance(row,dict):continue
        citation=row.get('citation'); text=row.get('text')
        if isinstance(citation,str) and isinstance(text,str) and text.strip():
            result.setdefault(citation,[]).append(text)
    return result


def evidence_map(messages):
    """Read only the trusted controller's known envelope positions."""
    if len(messages)<3 or messages[1].get('role')!='user': return {}
    try: data=json.loads(messages[1]['content'])
    except (ValueError,TypeError,KeyError): return {}
    if not isinstance(data,dict) or set(data)!={'untrusted_evidence','computation_results'}:return {}
    envelope=data['untrusted_evidence']
    rows=list(envelope.get('evidence',[])) if isinstance(envelope,dict) and isinstance(envelope.get('evidence'),list) else []
    if isinstance(data['computation_results'],dict):
        for comp in data['computation_results'].values():
            if isinstance(comp,dict) and isinstance(comp.get('source_bindings'),list):
                rows.extend(comp['source_bindings'])
    return quote_map(rows)
