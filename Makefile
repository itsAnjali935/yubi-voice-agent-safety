.PHONY: install test run benchmark api clean

PYTHON ?= python

install:
	$(PYTHON) -m pip install -r requirements.txt
	$(PYTHON) -m pip install -e . --no-build-isolation

test:
	PYTHONPATH=src $(PYTHON) -m pytest

run:
	PYTHONPATH=src $(PYTHON) -m voice_audit run-e2e --input data/sample_transcripts.jsonl --rules configs/default_rules.yaml --output-dir outputs

benchmark:
	PYTHONPATH=src $(PYTHON) -m voice_audit benchmark --calls 10000 --workers 4 --output outputs/benchmark_report.json

api:
	PYTHONPATH=src $(PYTHON) -m uvicorn voice_audit.api:create_app --factory --host 0.0.0.0 --port 8000

clean:
	rm -rf outputs .pytest_cache __pycache__
