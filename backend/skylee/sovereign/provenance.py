"""Software-signed receipts. Signature authenticity is distinct from claim truth."""
from __future__ import annotations
import hashlib,hmac,os
from datetime import datetime,timezone
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from ..crypto import canonical,un64,b64

def merkle_root(leaves):
    if not leaves: raise ValueError('Receipt needs at least one leaf')
    layer=[hashlib.sha256(b'\x00'+canonical([k,v])).digest() for k,v in sorted(leaves.items())]
    while len(layer)>1:
        if len(layer)%2:layer.append(layer[-1])
        layer=[hashlib.sha256(b'\x01'+layer[i]+layer[i+1]).digest() for i in range(0,len(layer),2)]
    return layer[0].hex()

class ReceiptSigner:
    def __init__(self,settings):
        encoded=os.getenv('RECEIPT_SIGNING_KEY')
        if encoded:
            seed=un64(encoded); self.origin='operator_configured'
        elif settings.mode=='local':
            seed=hmac.new(un64(settings.master),b'skylee-v3-local-receipt-key',hashlib.sha256).digest();self.origin='local_development'
        else:raise ValueError('Production requires RECEIPT_SIGNING_KEY')
        self.key=Ed25519PrivateKey.from_private_bytes(seed)
        self.public=b64(self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))

    def issue(self,interaction_id,contents,policy,provider):
        salt=os.urandom(32)
        leaves={k:hashlib.sha256(b'skylee-content-v3\x00'+salt+canonical(v)).hexdigest() for k,v in contents.items()}
        claims={'version':'skylee-receipt-v3','receipt_id':str(uuid4()),'interaction_id':str(interaction_id),
            'issued_at':datetime.now(timezone.utc).isoformat(),'salt':b64(salt),'leaves':leaves,'merkle_root':merkle_root(leaves),
            'retention':policy,'provider':provider,'signing_key_origin':self.origin,
            'assurance':{'signature':'Ed25519','scope':'gateway_software_record','hardware_attestation':'not_verified',
                         'upstream_deletion_proven':False,'internal_capture':True,'absence_of_egress_proven':False}}
        return {'claims':claims,'public_key':self.public,'signature':b64(self.key.sign(canonical(claims)))}

def verify_receipt(receipt,trusted_public_key,contents=None):
    # Caller must pin the trusted key out of band. An embedded key is not a trust root.
    if receipt.get('public_key')!=trusted_public_key: raise ValueError('Untrusted receipt signer')
    claims=receipt['claims']
    Ed25519PublicKey.from_public_bytes(un64(trusted_public_key)).verify(un64(receipt['signature']),canonical(claims))
    if merkle_root(claims['leaves'])!=claims['merkle_root']: raise ValueError('Merkle root mismatch')
    checked=[]
    if contents is not None:
        salt=un64(claims['salt'])
        for name,value in contents.items():
            actual=hashlib.sha256(b'skylee-content-v3\x00'+salt+canonical(value)).hexdigest()
            if not hmac.compare_digest(actual,claims['leaves'].get(name,'')):raise ValueError('Content commitment mismatch')
            checked.append(name)
    return {'signature_valid':True,'content_fields_checked':checked,'assurance':claims['assurance'],
            'limitations':'A valid software signature authenticates a gateway assertion. It does not prove upstream deletion, factual correctness, hardware isolation or absence of other logs.'}
