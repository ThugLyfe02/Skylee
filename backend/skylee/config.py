from __future__ import annotations
import os, json, base64, hmac, hashlib, re
from datetime import datetime, timezone
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, model_validator

class Provider(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(pattern=r'^[a-zA-Z0-9_-]{1,50}$')
    kind: str
    base_url: str
    model: str = Field(min_length=1, max_length=200)
    tier: int = Field(ge=1,le=2)
    key_env: str | None = None
    approval: str | None = None
    expires: datetime | None = None
    input_usd_per_million: float | None = Field(default=None,ge=0,allow_inf_nan=False)
    output_usd_per_million: float | None = Field(default=None,ge=0,allow_inf_nan=False)
    revision: str | None = Field(default=None,pattern=r"^sha256:[0-9a-f]{64}$")
    context_tokens: int = Field(default=32768,ge=1024,le=2000000)
    max_parallel: int = Field(default=1,ge=1,le=128)
    # Cloud enrollment is an operator attestation, not proof of vendor retention.
    # These fields are included in the scheduler's complete provider fingerprint.
    account: str | None = Field(default=None, max_length=100)
    region: str | None = Field(default=None, max_length=50)
    resource: str | None = Field(default=None, max_length=63)
    auth_mode: str | None = None
    client_id: str | None = None
    aws_profile: str | None = Field(default=None, pattern=r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    deployment_scope: str | None = None
    approval_sha256: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')
    @model_validator(mode='after')
    def validate_endpoint(self):
        allowed={'local':('http://ollama:11434/v1','http://vllm:8000/v1'),'openai':('https://api.openai.com/v1',),'openrouter':('https://openrouter.ai/api/v1',)}
        cloud_fields=(self.account,self.region,self.resource,self.auth_mode,self.client_id,self.aws_profile,self.deployment_scope,self.approval_sha256)
        if self.kind in allowed:
            if self.base_url not in allowed[self.kind]:
                raise ValueError('Endpoint not in compiled egress allowlist')
            if any(x is not None for x in cloud_fields):
                raise ValueError('Cloud credentials and enrollment cannot be mixed with another adapter')
            expected={'local':None,'openai':'OPENAI_API_KEY','openrouter':'OPENROUTER_API_KEY'}[self.kind]
            if self.key_env != expected:
                raise ValueError('Provider credential must use its dedicated secret')
        elif self.kind in ('azure','bedrock','vertex'):
            if not self.account or not self.region or not self.approval_sha256:
                raise ValueError('Cloud provider requires account, region and approval evidence digest')
            if self.kind=='azure':
                if self.aws_profile is not None:raise ValueError('AWS profiles cannot be used by Azure')
                if not self.resource or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',self.resource):
                    raise ValueError('Invalid Azure resource name')
                if not re.fullmatch(r'[a-z][a-z0-9]{1,31}',self.region) or self.region in ('global','datazone'):
                    raise ValueError('Azure region must be explicitly approved')
                if str(UUID(self.account))!=self.account:
                    raise ValueError('Azure account must be the canonical Entra tenant UUID')
                if self.deployment_scope!='regional':
                    raise ValueError('Only operator-attested regional Azure deployments are supported')
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',self.model):
                    raise ValueError('Azure model must name an approved deployment')
                if self.auth_mode=='api_key':
                    if self.key_env!='AZURE_OPENAI_API_KEY' or self.client_id is not None:
                        raise ValueError('Azure API keys must use their dedicated secret')
                elif self.auth_mode in ('workload_identity','managed_identity'):
                    if self.key_env is not None or not self.client_id or str(UUID(self.client_id))!=self.client_id:
                        raise ValueError('Azure identity requires a canonical client UUID and no API key')
                else:raise ValueError('Unsupported Azure credential mode')
                expected=f'https://{self.resource}.openai.azure.com/openai/v1'
            elif self.kind=='bedrock':
                if not re.fullmatch(r'[0-9]{12}',self.account):
                    raise ValueError('Bedrock account must be an AWS account ID')
                if not re.fullmatch(r'(?:us|eu|ap|ca|sa|me|af|il|mx)-[a-z]+-[1-9]',self.region):
                    raise ValueError('Only commercial regional Bedrock endpoints are supported')
                # No inference profiles, prompt ARNs, provisioned/marketplace endpoints or cross-region aliases.
                publishers={'ai21','amazon','anthropic','cohere','deepseek','meta','mistral','openai','qwen'}
                if not re.fullmatch(r'[a-z][a-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9._:-]{0,160}',self.model) or self.model.split('.')[0] not in publishers:
                    raise ValueError('Bedrock requires a direct foundation model ID')
                if self.auth_mode!='aws_chain' or any(x is not None for x in (self.key_env,self.resource,self.client_id,self.deployment_scope)):
                    raise ValueError('Bedrock must use only its AWS credential chain')
                expected=f'https://bedrock-runtime.{self.region}.amazonaws.com'
            else:
                if not re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]',self.account):
                    raise ValueError('Vertex account must be a Google Cloud project ID')
                if not re.fullmatch(r'(?:us|europe|asia|australia|northamerica|southamerica|me|africa)-[a-z]+[1-9][0-9]?',self.region):
                    raise ValueError('Vertex requires a regional endpoint; global routing is disabled')
                if not re.fullmatch(r'gemini-[A-Za-z0-9][A-Za-z0-9._-]{0,120}',self.model):
                    raise ValueError('Vertex supports approved Google Gemini publisher model IDs only')
                if self.auth_mode!='google_adc' or any(x is not None for x in (self.key_env,self.resource,self.client_id,self.aws_profile,self.deployment_scope)):
                    raise ValueError('Vertex must use only Google Application Default Credentials')
                expected=f'https://{self.region}-aiplatform.googleapis.com/v1'
            if self.base_url!=expected:
                raise ValueError('Cloud endpoint must exactly match the enrolled resource and region')
        else:raise ValueError('Endpoint not in compiled egress allowlist')
        if self.kind!='local' and (not self.approval or not self.approval.strip() or len(self.approval)>500 or not self.expires or self.expires.tzinfo is None):
            raise ValueError('External provider requires documented account/model approval and expiry')
        return self
    def authorized(self):
        if self.kind=='local':return True
        if self.expires is None or self.expires<=datetime.now(timezone.utc):return False
        if self.key_env:return bool(os.getenv(self.key_env,'').strip())
        if self.kind=='azure' and self.auth_mode=='workload_identity':
            return bool(os.getenv('AZURE_FEDERATED_TOKEN_FILE'))
        # Eligibility is policy only. The adapter obtains and checks workload credentials
        # before sending a prompt; absence/expiry never falls back to another secret.
        return self.kind in ('azure','bedrock','vertex')

class Settings:
    def __init__(self):
        self.mode=os.getenv('SKYLEE_MODE','local'); worker=os.getenv('SERVICE_ROLE')=='worker'
        if self.mode not in ('local','production'): raise ValueError('invalid mode')
        self.db=os.environ['DATABASE_URL']; self.redis=os.getenv('REDIS_URL','redis://redis:6379/0')
        self.bucket=os.getenv('S3_BUCKET','skylee-private'); self.s3_endpoint=os.getenv('S3_ENDPOINT','http://minio:9000')
        self.s3_kms=os.getenv('S3_KMS_KEY_ID') or None; self.kms=os.getenv('KMS_KEY_ID') or None; self.master=os.getenv('LOCAL_MASTER_KEY') or None
        graph_key=os.getenv('GRAPH_LINK_KEY')
        if graph_key: self.graph_link_key=base64.urlsafe_b64decode(graph_key)
        elif self.mode=='local' and self.master:self.graph_link_key=hmac.new(base64.urlsafe_b64decode(self.master),b'skylee-graph-link-v1',hashlib.sha256).digest()
        else:raise ValueError('production requires a private graph pseudonym key')
        if len(self.graph_link_key)!=32:raise ValueError('graph pseudonym key must be 256 bits')
        self.dev_jwt=os.getenv('LOCAL_JWT_SECRET'); self.issuer=os.getenv('OIDC_ISSUER'); self.audience=os.getenv('OIDC_AUDIENCE'); self.jwks=os.getenv('OIDC_JWKS_URL'); self.admin_acr=os.getenv('ADMIN_ACR')
        self.admin_cidrs=[x.strip() for x in os.getenv('ADMIN_CIDRS','').split(',') if x.strip()]
        self.origins=[x.strip() for x in os.getenv('ALLOWED_ORIGINS','http://localhost:5173').split(',') if x.strip()]
        self.providers=[Provider.model_validate(x) for x in json.loads(os.environ['PROVIDERS_JSON'])]
        if len({p.name for p in self.providers})!=len(self.providers): raise ValueError('duplicate provider names')
        self.embedding=os.getenv('EMBEDDING_MODEL','/models/embedding'); self.reranker=os.getenv('RERANKER_MODEL','/models/reranker'); self.ner=os.getenv('NER_MODEL','/models/en_core_web_sm')
        self.upload_max=int(os.getenv('UPLOAD_MAX_BYTES','52428800')); self.retention_days=int(os.getenv('RETENTION_DAYS','30'))
        # Registries are operator configuration. Uploaded schemas never enroll
        # origins, analyzers or credential references on their own.
        from .sovereign.connectors import policies, strict_json
        from .sovereign.binary_intelligence import AnalysisPolicy
        self.connector_policies=policies(self)
        from .sovereign.privacy_lab import policies as privacy_policies
        from .sovereign.bounty import policies as bounty_policies
        self.privacy_policies=privacy_policies(self)
        self.bounty_policies=bounty_policies(self)
        from .sovereign.royalties import policies as royalty_policies
        self.royalty_policies=royalty_policies(self)
        self.chat_refill_per_minute=int(os.getenv('CHAT_REFILL_PER_MINUTE','60'))
        self.chat_burst=int(os.getenv('CHAT_BURST','10'))
        if not 1<=self.chat_refill_per_minute<=6000 or not 1<=self.chat_burst<=100:
            raise ValueError('Chat admission policy is outside the bounded range')
        analyzers=strict_json(os.getenv('SKYLEE_ANALYZERS_JSON','[]').encode(),65536)
        if not isinstance(analyzers,list) or len(analyzers)>64:raise ValueError('Invalid analyzer registry')
        self.analysis_policies=[AnalysisPolicy.model_validate(x) for x in analyzers]
        if len({(x.analyzer,x.tenant_id,x.owner_id) for x in self.analysis_policies})!=len(self.analysis_policies):
            raise ValueError('Duplicate analyzer enrollment')
        crypto_flag=os.getenv('ENABLE_EXPERIMENTAL_CKKS','false')
        if crypto_flag not in ('true','false'):raise ValueError('Invalid experimental CKKS setting')
        self.worker_lane=os.getenv('WORKER_LANE','general')
        if self.worker_lane not in ('general','crypto'):raise ValueError('Invalid worker lane')
        self.crypto_jobs_enabled=crypto_flag=='true'
        self.crypto_worker_enabled=worker and self.worker_lane=='crypto' and self.crypto_jobs_enabled
        if self.worker_lane=='crypto' and not self.crypto_worker_enabled:raise ValueError('Crypto lane requires explicit experimental enrollment')
        if not 1<=self.retention_days<=3650: raise ValueError('retention days out of bounds')
        if self.mode=='production':
            if not all([self.kms,self.s3_kms]) or (not worker and not all([self.issuer,self.audience,self.jwks,self.admin_acr,self.admin_cidrs])): raise ValueError('production requires KMS, SSE-KMS, OIDC and admin network policy')
            if not self.s3_endpoint.startswith('https://') or (not worker and (not self.jwks.startswith('https://') or not self.issuer.startswith('https://'))): raise ValueError('production endpoints require TLS')
            if not worker and any(not x.startswith('https://') for x in self.origins): raise ValueError('production origins require TLS')
        elif not self.master or (not worker and (not self.dev_jwt or len(self.dev_jwt)<32)):
            raise ValueError('local mode requires generated master key and signing secret')
