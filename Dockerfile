FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md SUBMISSION.md ./
COPY configs ./configs
COPY data ./data
COPY src ./src
COPY tests ./tests

RUN mkdir -p /app/outputs

CMD ["python", "-m", "voice_audit", "run-e2e", "--input", "data/sample_transcripts.jsonl", "--rules", "configs/default_rules.yaml", "--output-dir", "outputs"]
