"""Frozen contract validation with one explicit backward-compatible enum extension."""
import copy,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def fingerprint(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def check(expected,rows,*,legacy_studio_enum=None):
    actual={r['operation']:r for r in rows}
    if len(actual)!=len(rows):raise ValueError('Duplicate operation contract')
    bad=[]
    for k,v in expected.items():
        row=actual.get(k)
        if row is None:bad.append(k);continue
        if fingerprint(row)==v:continue
        # Only the Studio family allowlist may grow. Project back to the exact
        # legacy list and hash all remaining fields, including consent.
        if k=='intelligence.analyze' and legacy_studio_enum is not None:
            try:
                projected=copy.deepcopy(row);field=projected['input_schema']['$defs']['Computation']['properties']['family'];current=field['enum']
                if current[:len(legacy_studio_enum)]==legacy_studio_enum and len(set(current))==len(current):
                    field['enum']=legacy_studio_enum
                    if fingerprint(projected)==v:continue
            except (KeyError,TypeError):pass
        bad.append(k)
    if bad:raise ValueError('Removed or changed frozen contracts: '+', '.join(sorted(bad)))
    return len(expected)
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--live',action='store_true');args=p.parse_args()
    expected=json.loads((ROOT/'docs/v72_contract_digests.json').read_text());legacy=json.loads((ROOT/'docs/v72_studio_family_enum.json').read_text());current=json.loads((ROOT/'docs/v75_contract_digests.json').read_text());rows=json.loads((ROOT/'docs/operation_catalog.json').read_text())
    def verify(rows,label):
        print(f'{check(expected,rows,legacy_studio_enum=legacy)} historical {label} contracts compatible')
        v75_enum=json.loads((ROOT/'docs/v75_studio_family_enum.json').read_text()); latest=json.loads((ROOT/'docs/v76_contract_digests.json').read_text())
        print(f'{check(current,rows,legacy_studio_enum=v75_enum)} V7.5 {label} contracts compatible')
        v76_enum=json.loads((ROOT/'docs/v76_studio_family_enum.json').read_text())
        print(f'{check(latest,rows,legacy_studio_enum=v76_enum)} V7.6 {label} contracts compatible')
        v77=json.loads((ROOT/'docs/v77_contract_digests.json').read_text())
        print(f'{check(v77,rows)} V7.7 {label} contracts exact')
    verify(rows,'catalog')
    if args.live:
        from skylee.sovereign.service import catalog
        verify(catalog(),'live')
