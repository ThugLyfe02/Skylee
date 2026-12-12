"""Local NER + deterministic pattern detection. A best-effort DLP control, not a proof of absence."""
import re, secrets
PATTERNS={
 'EMAIL':r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',
 'SSN':r'\b\d{3}-\d{2}-\d{4}\b',
 'NUMBER':r'(?<!\w)(?:\d[ -]?){13,19}(?!\w)',
 'SECRET':r'(?i)\b(?:sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,})\b',
 'PHONE':r'(?<!\w)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\w)'}
TOKEN=re.compile(r'\[SKY_[0-9a-f]{16}_[A-Z_]+_\d+\]')

class Masker:
    def __init__(self,ner=None): self.ner=ner
    def mask(self,text,mapping=None,prefix=None):
        mapping={} if mapping is None else mapping; prefix=prefix or secrets.token_hex(8)
        spans=[]
        for typ,pat in PATTERNS.items(): spans.extend((m.start(),m.end(),typ) for m in re.finditer(pat,text))
        if self.ner:
            spans.extend((e.start_char,e.end_char,e.label_) for e in self.ner(text).ents if e.label_ in {'PERSON','GPE','LOC','ORG','FAC','NORP'})
        spans.sort(key=lambda x:(x[0],-(x[1]-x[0])))
        merged=[]
        for start,end,typ in spans:
            if merged and start<merged[-1][1]:
                old=merged[-1]; merged[-1]=(old[0],max(old[1],end),old[2]); continue
            merged.append((start,end,typ))
        out=[]; pos=0; inverse={v:k for k,v in mapping.items()}
        for start,end,typ in merged:
            raw=text[start:end]; key=inverse.get(raw)
            if not key: key=f'[SKY_{prefix}_{typ}_{len(mapping)+1}]'; mapping[key]=raw; inverse[raw]=key
            out.extend([text[pos:start],key]); pos=end
        out.append(text[pos:]); return ''.join(out),mapping
    def projection(self,text):
        red,_=self.mask(text)
        return TOKEN.sub(lambda m:'['+m.group(0).split('_')[2]+']',red)

class Rehydrator:
    def __init__(self,mapping): self.mapping=mapping; self.pending=''
    def feed(self,text,final=False):
        self.pending+=text; out=[]
        # Hold only a possible token prefix, not arbitrary trailing text.
        while self.pending:
            start=self.pending.find('[')
            if start<0: out.append(self.pending); self.pending=''; break
            out.append(self.pending[:start]); self.pending=self.pending[start:]
            hit=next((k for k in self.mapping if self.pending.startswith(k)),None)
            if hit: out.append(self.mapping[hit]); self.pending=self.pending[len(hit):]; continue
            if not final and any(k.startswith(self.pending) for k in self.mapping): break
            out.append(self.pending[0]); self.pending=self.pending[1:]
        return ''.join(out)

# Linkable projection is confined to the private graph; ordinary retrieval keeps generic redaction.
# HMACs are pseudonyms, not anonymization: equality is visible to authorized graph readers.
def linkable_projection(masked,mapping,key,tenant,owner):
    import hashlib,hmac,json,unicodedata
    kinds={'PERSON','ORG','GPE','LOC','FAC','NORP'}
    def replace(m):
        token=m.group(0); typ=token.split('_')[2]; value=mapping.get(token)
        if typ not in kinds or value is None:return '['+typ+']'
        normalized=' '.join(unicodedata.normalize('NFKC',value).casefold().split())
        payload=json.dumps(['graph-link-v1',str(tenant),str(owner),typ,normalized],ensure_ascii=False,separators=(',',':')).encode()
        return 'entity_'+typ.lower()+'_'+hmac.new(key,payload,hashlib.sha256).hexdigest()[:32]
    return TOKEN.sub(replace,masked)

def generic_projection(masked):return TOKEN.sub(lambda m:'['+m.group(0).split('_')[2]+']',masked)
