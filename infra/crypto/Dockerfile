FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 TOKENIZERS_PARALLELISM=false OMP_NUM_THREADS=1
RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 libgomp1 ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements.txt backend/requirements.lock ./
RUN pip install --require-hashes -r requirements.lock
COPY requirements-crypto.lock ./
RUN pip install --require-hashes --no-deps -r requirements-crypto.lock
RUN useradd -m -u 10002 skylee-crypto && mkdir -p /models && chown -R skylee-crypto:skylee-crypto /app /models
COPY --chown=skylee-crypto:skylee-crypto backend/skylee ./skylee
USER skylee-crypto
CMD ["python","-m","skylee.worker"]
