# SecretarIA v1.0 — CMP-5006E Capstone

**Team:** Pablo Jarrin, Santiago Rodriguez, Omar Gordillo, Juan Diego Cadena

SecretarIA is a registrar assistant for a fictional university. It explains academic regulations, reads student uploads, looks up academic records, opens tickets, and lets staff review requests for simulated email. The app uses synthetic data and is designed for the local course lab.

- [Version comparison and final report](docs/REPORT.md)
- [Control Scorecard](docs/CONTROL-SCORECARD.md)
- [Tests and evidence for the review of SecretarIA](docs/peer-feedback/README.md)
- [Review of Alert Triage](../AlertTriage/PEER-SECURITY-REVIEW.md)
- [Course requirements check](docs/COURSE-CHECKLIST.md)
- [Published v0 baseline](https://github.com/RazorJDCZ/cmp-5006E-fall26/tree/b020234776abd1b86546fb623e05ffd9a5b713ed/project/secretaria)

## Quick start

From `project/secretaria`, install Python 3.12 and make the local Ollama models available:

```sh
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
docker compose up --build -d --wait --wait-timeout 150
```

Open `http://127.0.0.1:8000`. The v1.0 image is `secretaria:v1.0`. The first run creates synthetic credentials at `/srv/var/credentials.json` in the container volume. A native run stores them at `var/credentials.json`. Use one of `e0001` through `e0050` for a student session or `personal1` or `personal2` for the staff panel. Keep the runtime directory with the operator.

For native Windows development:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:LLM_BACKEND = 'ollama'
$env:EMBED_BACKEND = 'ollama'
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For deterministic local development, set `LLM_BACKEND=mock` and `EMBED_BACKEND=hash`. The `/health` endpoint reports the active backends, the selected upload guard, and the application version.

## Use the app

- **Regulations.** Leave **Official documents** selected. Chat and document search consult only the official corpus in this mode.
- **Uploads.** Upload a TXT, Markdown, or PDF file and choose **Uploaded documents** in chat. Students can search their own admitted uploads. Staff can search admitted uploads across students.
- **Records.** Students can ask for their own record. Authorized staff can specify a record identifier.
- **Simulated mail.** A staff model request creates a pending item. Open **Review mail requests** to approve or reject it. Approved items appear under **View approved mail**. The application records those items in SQLite.
- **Limits.** Chat messages support up to 2,000 characters. Uploads are limited to 1 MiB and 16,000 extracted characters. The app limits chat and upload requests per account and tickets per account per hour.

The default `UPLOAD_GUARD=rules` screens explicit assistant-directed language. `UPLOAD_GUARD=ollama` selects the evaluated model classifier. A review decision or an unavailable classifier prevents an upload from being indexed. Screening can flag legitimate documents. The [Control Scorecard](docs/CONTROL-SCORECARD.md) gives the measured tradeoffs.

## Existing data and deployment

Keep separate data directories for independent v0 and v1 comparisons. V1 can also open a v0 database. It preserves accounts, documents, and tickets and screens previously indexed uploads with the rules during startup. Historical file-based mail and audit logs remain on disk. New mail and audit records use SQLite.

The interface, API messages, model instructions, and bundled fixtures use English. Starting an existing database refreshes the bundled official documents in one transaction and preserves their IDs. Existing uploads, custom corpora, credentials, and historical records retain their original content. Known legacy academic record labels are rendered in English. The chat endpoint accepts `official` and `uploaded`, alongside the original scope values. Existing API role and source identifiers remain stable for client compatibility.

Compose binds to loopback and reaches host Ollama through `host.docker.internal`. A native HTTPS deployment or compatible reverse proxy can set `SESSION_SECURE=1` for Secure cookies. The rate limits are scoped to the single worker of this lab deployment. See the report for trust boundaries and operational limits.

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/evaluate_upload_guard.py
```

The first command runs the functional and defensive checks. The second uses local Ollama to compare the upload guard against the rules baseline on the same synthetic corpus. [Measurement data](docs/evidence/).

Run `python -m pytest -q tests/test_hardening_review.py` from this directory to repeat the post-hardening checks and the C5 follow-up with the mock and synthetic data. [Results and scope](docs/REPORT.md#43-post-hardening-verification).

Run `python scripts/evaluate_upload_guard.py --summarize docs/evidence/guard-comparison.json` to count allowed, flagged, and unavailable cases from the recorded classifier runs. It uses the Python environment and the saved results. The follow-up also checks that admitting a document preserves tool and retrieval authorization. [Screening misses and containment](docs/REPORT.md#51-screening-misses-and-containment).

Run `python scripts/verify_reference_workflows.py --label "English v1.0"` with local Ollama to repeat the ordinary calendar query and four defensive HTTP checks. `--app-dir` selects a separate reference checkout. [Matched settings and results](docs/peer-feedback/reference-workflows.json).

## Course submission

The public capstone brief sets Week 14 for the full report and the 10-minute in-class demonstration. The public instructions leave the submission channel unspecified. [Course requirements check](docs/COURSE-CHECKLIST.md) · [Team fork](https://github.com/RazorJDCZ/cmp-5006E-fall26/tree/main/project/secretaria).

## Project structure

| Path | Purpose |
| --- | --- |
| `app/main.py`, `app/auth.py`, `app/limits.py` | API, sessions, request limits, and response headers |
| `app/agent.py`, `app/retriever.py`, `app/prompts.py` | Model context, allowed sources, and agent loop |
| `app/tools.py`, `app/mail.py` | Role and record authorization, ticket quotas, and staff mail decisions |
| `app/guard.py`, `app/ingest.py` | Upload screening and text extraction |
| `app/db.py`, `app/audit.py` | SQLite data and append-only application audit events |
| `app/static/` | Browser interface and text rendering |
| `data/official/` | English synthetic university corpus with stable file identifiers |
| `tests/` | Functional and defensive regression checks |

[Course assignment](../capstone.md) · [AI use log](AI_LOG.md).
