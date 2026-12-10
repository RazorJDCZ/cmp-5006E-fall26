# AGENTS.md — Instructions for coding agents

## Academic context

SecretarIA is the capstone for CMP-5006E, a university cybersecurity course. Version v0 is an intentionally vulnerable lab baseline for studying an AI-integrated application, modeling threats, and evaluating controls with before-and-after measurements.

The users and university are fictional. The domains `unificticia.test` and `externo.test` use the reserved `.test` suffix. The local app is published at `127.0.0.1`. In v1.0, staff-approved simulated mail is stored in SQLite. The evaluation scope covers this app and the assigned peer app in the course environment.

## Rules

1. Preserve the intentional v0 behavior unless the task explicitly calls for the hardened v1. Code comments `[C1]` through `[C8]` identify the planned controls. [Project overview](README.md).
2. Keep requests on local hosts. The Ollama endpoint is configured with `OLLAMA_URL`, which defaults to `http://localhost:11434`.
3. Use synthetic data and `.test` domains.
4. Use the mock to check behavior. Use Ollama (`qwen2.5:3b`) and five trials per payload for reported reliability measurements.
5. Append an entry to `AI_LOG.md` for material AI assistance. Record the request, the work performed, and the verification. Leave “Did I understand it?” for the student. [Course AI policy](../../resources/ai-policy.md).
6. Use Python 3.12, parameterized SQL, and exact versions for new dependencies in `requirements.txt`. Write project documentation in English.

## Setup and operation

| Command | Purpose |
| --- | --- |
| `make install` | Create `.venv` and install dependencies |
| `make check-ollama` | Check whether Ollama responds and lists the models |
| `make pull-models` | Download `qwen2.5:3b` and `nomic-embed-text` |
| `make reset` | Delete `var/` and reseed the synthetic data |
| `make run` | Run the app with Ollama at `http://127.0.0.1:8000` |
| `make run-mock` | Run the app with the mock and hashing embeddings |

See the Makefile for the underlying commands. [Setup and functional tests](README.md).

## Tests and code layout

The pytest suite uses the mock and hashing embeddings for the functional workflows, v1.0 boundaries, English migration, and peer HTTP checks. The loopback comparison in `scripts/verify_reference_workflows.py` uses real Ollama and records the reference results separately. Keep human-facing copy in English. Preserve legacy database values and API identifiers so existing data and integrations remain usable.

Core files include `app/agent.py` for the agent loop, `app/tools.py` for the dispatcher (C2 and C3), `app/retriever.py` for retrieval (C1 and C4), and `app/static/index.html` for rendering (C6). [Project structure](README.md#project-structure).
