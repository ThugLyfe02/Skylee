"""Stage-level observations with explicit causal uncertainty."""
import time
from contextlib import contextmanager
from dataclasses import dataclass,field

@dataclass
class Trace:
    stages:list=field(default_factory=list)
    @contextmanager
    def stage(self,name):
        start=time.monotonic();outcome='ok'
        try:yield
        except BaseException as exc:
            outcome=type(exc).__name__;raise
        finally:self.stages.append({'stage':name,'ms':round((time.monotonic()-start)*1000,2),'outcome':outcome})

    def diagnosis(self,state,evidence,attempts):
        failures=[x['stage'] for x in self.stages if x['outcome']!='ok']
        if state=='interrupted': label='delivery_interruption'
        elif failures:label=failures[0]+'_failure'
        elif state!='complete':label='unknown_failure'
        elif evidence.get('status') in ('invalid_citations','uncited','no_evidence','conflicting_evidence'):label=evidence['status']
        elif any(x['outcome']!='complete' for x in attempts):label='recovered_inference_failure'
        else:label='no_observed_fault'
        return {'label':label,'causal_status':'observational_hypothesis','stages':self.stages}
