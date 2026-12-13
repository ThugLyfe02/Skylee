import asyncio, threading
from .pii import Masker

class LocalModels:
    def __init__(self,s): self.s=s; self._lock=threading.Lock(); self._embed=self._rank=self._mask=None; self.gate=asyncio.Semaphore(2)
    def load(self):
        from sentence_transformers import SentenceTransformer,CrossEncoder
        import spacy
        self._embed=SentenceTransformer(self.s.embedding,local_files_only=True,trust_remote_code=False,device='cpu')
        self._rank=CrossEncoder(self.s.reranker,local_files_only=True,trust_remote_code=False,device='cpu',max_length=512)
        self._mask=Masker(spacy.load(self.s.ner))
        if self._embed.get_sentence_embedding_dimension()!=384: raise ValueError('embedding model dimension mismatch')
    def ensure(self):
        if self._mask is None:
            with self._lock:
                if self._mask is None: self.load()
    async def call(self,fn,*a):
        async with self.gate:
            return await asyncio.to_thread(fn,*a)
    def _mask_text(self,text,mapping,prefix): self.ensure(); return self._mask.mask(text,mapping,prefix)
    async def mask(self,text,mapping=None,prefix=None): return await self.call(self._mask_text,text,mapping,prefix)
    def _projection(self,text): self.ensure(); return self._mask.projection(text)
    async def project(self,text): return await self.call(self._projection,text)
    def _vectors(self,texts,query):
        self.ensure(); return self._embed.encode([('query: ' if query else 'passage: ')+t for t in texts],normalize_embeddings=True,show_progress_bar=False).tolist()
    async def vectors(self,texts,query=False): return await self.call(self._vectors,texts,query)
    def _rerank(self,q,texts): self.ensure(); return self._rank.predict([(q,x) for x in texts],show_progress_bar=False).tolist()
    async def rank(self,q,texts): return await self.call(self._rerank,q,texts)
    def _split(self,text,size):
        self.ensure(); tok=self._embed.tokenizer
        offsets=tok(text,add_special_tokens=False,truncation=False,return_offsets_mapping=True)['offset_mapping']
        if not offsets:return []
        # Slice original character offsets instead of decoding normalized WordPiece tokens.
        return [text[0 if i==0 else offsets[i][0]:offsets[i+size][0] if i+size<len(offsets) else len(text)] for i in range(0,len(offsets),size)]
    async def split(self,text,size): return await self.call(self._split,text,size)
