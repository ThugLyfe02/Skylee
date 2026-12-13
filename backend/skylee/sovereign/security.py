"""Explicit privacy planning and enclave-recipient KMS integration."""
from __future__ import annotations
import hashlib,re
from pydantic import BaseModel,ConfigDict,Field
from .provenance import verify_receipt

class PrivacyPlan(BaseModel):
    model_config=ConfigDict(extra='forbid')
    text:str=Field(min_length=1,max_length=24000)
    sensitive_terms:list[str]=Field(default_factory=list,max_length=128)
    independent_parts:list[str]=Field(default_factory=list,max_length=8)

class VerifyReceipt(BaseModel):
    model_config=ConfigDict(extra='forbid')
    receipt:dict
    trusted_public_key:str=Field(min_length=40,max_length=64)
    contents:dict|None=None

OPERATIONS={'security.privacy_plan':PrivacyPlan,'security.verify_receipt':VerifyReceipt}
CONSENTS={}

async def perform(ctx,operation,payload):
    data=OPERATIONS[operation].model_validate(payload)
    if isinstance(data,VerifyReceipt):return verify_receipt(data.receipt,data.trusted_public_key,data.contents)
    masked,mapping=await ctx.models.mask(data.text)
    for i,term in enumerate(sorted(set(data.sensitive_terms),key=len,reverse=True)):
        if not term: raise ValueError('Empty sensitive term')
        token=f'[PRIVATE_{i:04d}]'; masked=masked.replace(term,token);mapping[token]=term
    # Parts are independently provided by the user. No false claim of secret-sharing security.
    shards=[]
    for part in data.independent_parts:
        projected,local_map=await ctx.models.mask(part)
        for i,term in enumerate(sorted(set(data.sensitive_terms),key=len,reverse=True)):
            projected=projected.replace(term,f'[PRIVATE_{i:04d}]')
        shards.append({'text':projected,'remaining_numeric_literals':len(re.findall(r'\b\d+(?:\.\d+)?\b',projected))})
    result={'masked':masked,'shards':shards,'mapping':mapping,'external_dispatch':False,
            'classification':'pseudonymized_still_confidential','risk':'Context, rare phrases and numbers may re-identify sources. Human or local-model review cannot prove zero leakage.',
            'numeric_relationships_preserved':False,'cryptographic_secret_sharing':False}
    rid=await ctx.store.create('security.privacy_plan',result,parents=[])
    return {'record_id':str(rid),**{k:v for k,v in result.items() if k!='mapping'}}

class NitroRecipientKMS:
    """Uses AWS verification and recipient encryption; requires a measured-enclave KMS policy.

    This adapter belongs inside a real enclave integration. It never returns a plaintext DEK
    to the host, and does not represent an attestation of third-party inference.
    """
    def __init__(self,kms,key_arn):
        if not key_arn.startswith('arn:aws:kms:'):raise ValueError('Explicit KMS key ARN required')
        self.kms=kms;self.key_arn=key_arn

    def generate(self,attestation_document,encryption_context):
        if not 1<=len(attestation_document)<=262144:raise ValueError('Invalid attestation document size')
        response=self.kms.generate_data_key(KeyId=self.key_arn,KeySpec='AES_256',EncryptionContext=encryption_context,
            Recipient={'KeyEncryptionAlgorithm':'RSAES_OAEP_SHA_256','AttestationDocument':attestation_document})
        if response.get('Plaintext') or not response.get('CiphertextForRecipient'):
            raise RuntimeError('KMS failed recipient-only key delivery')
        return {'wrapped_key':response['CiphertextBlob'],'recipient_ciphertext':response['CiphertextForRecipient'],
                'attestation_sha256':hashlib.sha256(attestation_document).hexdigest(),'provider_retention_proven':False}
