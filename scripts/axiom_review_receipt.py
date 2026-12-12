"""Offline Ed25519 review receipts; pinned reviewer key is external trust input.
Signing attests to a review statement, not truth or production release authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')


def digest(data):return hashlib.sha256(data).hexdigest()


def issue(report_bytes, reviewer, author, key, verdict):
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('Ed25519 key required')
    if not reviewer or not author or reviewer==author or verdict not in ('accept_for_review','reject'):raise ValueError('Invalid review identity or verdict')
    public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    statement={'format':'skylee-review-v1','report_sha256':digest(report_bytes),'reviewer':reviewer,'candidate_author':author,'reviewer_key_sha256':digest(public),'verdict':verdict,'production_authority':False}
    return {'statement':statement,'signature':key.sign(canonical(statement)).hex()}


def verify(report_bytes, receipt, pinned_key, expected_reviewer, expected_author):
    if not isinstance(pinned_key,Ed25519PublicKey):raise ValueError('Ed25519 key required')
    if set(receipt)!={'statement','signature'}:raise ValueError('Invalid receipt envelope')
    s=receipt['statement']; public=pinned_key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    expected={'format':'skylee-review-v1','report_sha256':digest(report_bytes),'reviewer':expected_reviewer,'candidate_author':expected_author,'reviewer_key_sha256':digest(public),'verdict':s.get('verdict'),'production_authority':False}
    if not expected_reviewer or not expected_author or expected_reviewer==expected_author or s!=expected or s['verdict'] not in ('accept_for_review','reject'):raise ValueError('Review binding mismatch')
    try:pinned_key.verify(bytes.fromhex(receipt['signature']),canonical(s))
    except (InvalidSignature,ValueError,TypeError) as exc:raise ValueError('Invalid reviewer signature') from exc
    return {'signature_valid':True,'verdict':s['verdict'],'report_sha256':s['report_sha256'],'production_authority':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['issue','verify']);p.add_argument('--report',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);p.add_argument('--key',type=Path,required=True);p.add_argument('--reviewer',required=True);p.add_argument('--author',required=True);p.add_argument('--verdict',choices=['accept_for_review','reject'],default='reject');a=p.parse_args();report=a.report.read_bytes()
    if a.action=='issue':
        key=serialization.load_pem_private_key(a.key.read_bytes(),password=None)
        with a.receipt.open('x') as out:json.dump(issue(report,a.reviewer,a.author,key,a.verdict),out,indent=2)
    else:
        key=serialization.load_pem_public_key(a.key.read_bytes());print(json.dumps(verify(report,json.loads(a.receipt.read_text()),key,a.reviewer,a.author),indent=2))

if __name__=='__main__':main()
