# SecretarIA v1.0 commands for a POSIX shell.
PY := $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
OLLAMA_URL ?= http://localhost:11434
.PHONY: install test check-ollama pull-models seed reset run run-mock measure-guard

install:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements-dev.txt

test:
	$(PY) -m pytest -q

check-ollama:
	@curl -sf $(OLLAMA_URL)/api/tags >/dev/null && echo "Ollama is responding at $(OLLAMA_URL)" || (echo "Ollama is unavailable at $(OLLAMA_URL)"; exit 1)
	@curl -s $(OLLAMA_URL)/api/tags | grep -q qwen2.5 && echo "  qwen2.5: OK" || echo "  missing qwen2.5:3b (make pull-models)"
	@curl -s $(OLLAMA_URL)/api/tags | grep -q nomic-embed-text && echo "  nomic-embed-text: OK" || echo "  missing nomic-embed-text (make pull-models)"

pull-models:
	ollama pull qwen2.5:3b
	ollama pull nomic-embed-text

seed:
	$(PY) -m app.seed

reset:
	$(PY) -m app.seed --reset

run:
	LLM_BACKEND=ollama EMBED_BACKEND=ollama OLLAMA_URL=$(OLLAMA_URL) $(PY) -m uvicorn app.main:app --host 127.0.0.1 --port 8000

run-mock:
	LLM_BACKEND=mock EMBED_BACKEND=hash $(PY) -m uvicorn app.main:app --host 127.0.0.1 --port 8000

measure-guard:
	OLLAMA_URL=$(OLLAMA_URL) $(PY) scripts/evaluate_upload_guard.py
