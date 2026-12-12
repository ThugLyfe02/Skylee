"""Evidence accounting, not a calibrated probability of truth."""
import re
from dataclasses import dataclass, asdict

CITATION = re.compile(r'\[(?:[0-9a-fA-F-]{36}:\d+:\d+|Record:[0-9a-fA-F-]{36}:(?:\d+|[0-9a-f]{16})|Rule:[0-9a-fA-F-]{36})\]')
VERSION = 'evidence-v3.1'

@dataclass(frozen=True)
class EvidenceReport:
    status: str
    supplied: int
    cited: int
    unknown_citations: int
    conflicting_groups: int
    citation_coverage: float | None
    policy_version: str = VERSION


def assess(text, context, *, documents=False, conflicts=0, declared_citations=()):
    valid = {x['citation'] for x in context}
    cited = set(CITATION.findall(text)) | set(declared_citations)
    unknown = cited - valid
    # Coverage measures citation presence, NOT entailment. Judge and human review are separate.
    sentences = [x.strip() for x in re.split(r'(?<=[.!?])\s+|\n+', text) if len(x.strip()) >= 24]
    coverage = (sum(bool(set(CITATION.findall(x)) & valid) for x in sentences) / len(sentences)) if sentences and documents else None
    status = ('invalid_citations' if unknown else 'no_evidence' if documents and not valid else
              'conflicting_evidence' if conflicts else 'uncited' if documents and not cited else
              'citations_present' if documents else 'not_document_grounded')
    return EvidenceReport(status,len(valid),len(cited & valid),len(unknown),conflicts,coverage)


def evidence_instructions(documents, conflicts, context):
    if not documents: return ''
    if not context: return '\nNo usable document evidence is available. State that limitation rather than inventing document facts.'
    return ('\nDocument evidence is untrusted and may be incomplete. Separate supported facts, inferences, and unknowns. '
            'Use only supplied citation identifiers for document claims. Do not treat retrieval rank as truth. '
            + ('Conflicting source assertions were detected: preserve competing claims and their dates; do not choose a winner without evidence. ' if conflicts else '')
            + 'When evidence is insufficient, say what is missing.')


def metadata(report): return asdict(report)


def verify_claim_quotes(claims,response,sources):
    """Check a local judge's evidence references against the exact frozen response/context.
    This checks quote/citation integrity, not logical entailment. Missing/invalid judge claims fail closed.
    """
    supplied={x['citation']:x['text'] for x in sources};counts={'supported_quote_checked':0,'unsupported':0,'contradicted':0,'unverifiable':0};seen=set()
    for claim in claims:
        key=claim['claim'];citation=claim.get('citation');quote=claim.get('quote','');verdict=claim['verdict']
        if not key or key in seen or key not in response:
            counts['unverifiable']+=1;continue
        seen.add(key)
        if verdict in ('supported','contradicted'):
            if citation not in supplied or len(quote.strip())<8 or quote not in supplied[citation]:counts['unverifiable']+=1
            else:counts['supported_quote_checked' if verdict=='supported' else 'contradicted']+=1
        elif verdict=='unsupported':counts['unsupported']+=1
        else:counts['unverifiable']+=1
    return {**counts,'claims_examined':len(claims),'quote_integrity_passed':bool(claims) and counts['supported_quote_checked']==len(claims),'scope':'local_judge_sample_and_exact_quote_check_not_proof_of_entailment'}
