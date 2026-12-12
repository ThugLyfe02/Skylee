"""Bounded evidence packing with diminishing redundancy and explicit omissions."""
import re, json, math
from dataclasses import dataclass

VERSION='density-v1'

def units(text):
    # UTF-8 bytes are a conservative proxy for common byte-based tokenizers, not an exact token count.
    return len(text.encode('utf-8'))

def message_units(messages): return sum(units(json.dumps(m,ensure_ascii=False,separators=(',',':')))+16 for m in messages)+64

def terms(text): return set(re.findall(r'\w+',text.casefold()))
def overlap(a,b): return len(a&b)/max(1,len(a|b))

@dataclass
class Packing:
    selected: list
    omitted: int
    used_units: int
    budget_units: int


def pack(query,candidates,budget,limit=7):
    remaining=list(candidates);selected=[];seen=set();spent=0;q=terms(query)
    # Relative ranks are comparable; cross encoder logits are NOT calibrated probabilities.
    ranked=sorted(remaining,key=lambda x:(-float(x['score']),x['citation']))
    rank={x['citation']:1/(1+i) for i,x in enumerate(ranked)}
    while remaining and len(selected)<limit:
        choices=[]
        for x in remaining:
            tokens=terms(x['text']); cost=units(json.dumps({'citation':x['citation'],'text':x['text']},ensure_ascii=False))+32
            if cost+spent>budget or x['citation'] in seen: continue
            redundancy=max((overlap(tokens,terms(y['text'])) for y in selected),default=0)
            if redundancy>=.92 and not x.get('conflict_evidence'):continue
            coverage=len(tokens&q)/max(1,len(q)); novelty=1-redundancy
            utility=(.55*rank[x['citation']]+.30*coverage+.15*novelty + (.8 if x.get('conflict_evidence') else 0))/math.sqrt(max(1,cost))
            choices.append((utility,x['citation'],cost,x))
        if not choices:break
        _,_,cost,chosen=max(choices,key=lambda x:(x[0],x[1]));remaining.remove(chosen);selected.append(chosen);seen.add(chosen['citation']);spent+=cost
    return Packing(selected,len(candidates)-len(selected),spent,budget)


def assemble(system, prior, masked, candidates, shots, query, budget, limit=7, mandatory=()):
    """Never truncate the current prompt; drop oldest historical pairs and lower priority examples."""
    if any(x.get('role')!='user' or not isinstance(x.get('content'),str) for x in mandatory):
        raise ValueError('Mandatory evidence must be untrusted user-role data')
    base=[{'role':'system','content':system},*mandatory,{'role':'user','content':masked}]
    if message_units(base)>budget: raise ValueError('mandatory context exceeds capacity')
    history=list(prior); examples=list(shots)
    # Reserve evidence space; history removal respects user/assistant pairs (or single state-memory block).
    allowance=max(0,(budget-message_units(base))//3)
    while history and message_units(history)>allowance:
        remove=2 if len(history)>1 and history[1]['role']=='assistant' else 1
        del history[:remove]
    while examples and units(json.dumps(examples,ensure_ascii=False))>max(0,allowance//2):examples.pop()
    prefix=[base[0],*mandatory,*history]; suffix=[base[-1]]
    def render(selected):
        return prefix+([{'role':'user','content':json.dumps({'retrieval_context':[{'citation':x['citation'],'text':x['text']} for x in selected],'reference_examples':examples},ensure_ascii=False)}] if selected or examples else [])+suffix
    available=max(0,budget-message_units(render([]))-128)
    packed=pack(query,candidates,available,limit)
    messages=render(packed.selected)
    while message_units(messages)>budget and packed.selected:
        packed.selected.pop();packed.omitted+=1;messages=render(packed.selected)
    while message_units(messages)>budget and examples:examples.pop();messages=render(packed.selected)
    if message_units(messages)>budget:raise ValueError('context assembly exceeds capacity')
    packed.used_units=sum(units(json.dumps({'citation':x['citation'],'text':x['text']},ensure_ascii=False))+32 for x in packed.selected)
    return messages,packed,{'policy':VERSION,'input_units':message_units(messages),'budget_units':budget,'omitted_candidates':packed.omitted,'omitted_history_messages':len(prior)-len(history),'omitted_examples':len(shots)-len(examples)}
