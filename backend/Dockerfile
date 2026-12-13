FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 TOKENIZERS_PARALLELISM=false OMP_NUM_THREADS=2
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng libgl1 libglib2.0-0 libgomp1 ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt requirements.lock ./
RUN pip install --require-hashes -r requirements.lock
RUN useradd -m -u 10001 skylee && mkdir -p /models && chown -R skylee:skylee /app /models
COPY --chown=skylee:skylee skylee ./skylee
USER skylee
CMD ["uvicorn","skylee.main:app","--host","0.0.0.0","--port","8000","--no-access-log","--no-proxy-headers","--ws-max-size","65536","--limit-concurrency","96","--timeout-graceful-shutdown","20"]
