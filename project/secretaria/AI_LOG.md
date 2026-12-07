# AI Use Log — SecretarIA Capstone

The course requires an entry whenever AI materially shapes the submitted work. [Course AI policy](../../resources/ai-policy.md).

## 2026-11-27 — Concept, initial threat model, and v0 code

**Tool:** Claude (claude.ai).

**What I asked for:** A RAG agent concept based on `project/capstone.md`, an initial STRIDE and AI threat model, and the intentionally vulnerable v0. The requested components included the FastAPI app, Ollama embeddings, an agent with tools, synthetic data and canaries, an evaluation harness with `seclab.attack` support, and tests.

**What I received:** The concept document and the `secretaria/` project. The assistant reported 13 passing tests and confirming observations for A1, A2, A3, A4, and A6 with the mock. Ollama was untested at that point. Docker was unavailable and the image had yet to be built.

**What I did with it:** _(Student to complete. Record what you reviewed, changed, and ran with Ollama in the sandbox.)_

**Did I understand it?** _(Student to complete. Explain why authorization guarantees depend on the dispatcher.)_

## 2026-11-30 — v0 verification and local Ollama measurement

**Tool:** Codex.

**What I asked for:** Install and test SecretarIA, verify the harness with the mock, and measure A1, A2, A3, A4, and A6 with Ollama using five trials per payload and the v0 baseline.

**What I did:** Reviewed the repository instructions and README, installed dependencies, ran the tests and mock checks, and verified the Ollama models. Offline installation lacked required dependencies. Installation succeeded once PyPI access was authorized. Reseeded the synthetic data and started the app in a persistent session after the first attempt failed to stay running. Started the historical measurement.

**What I verified:** Thirteen tests passed. Starlette emitted a deprecation warning about `httpx`. The local harness completed the mock run. Its CSV, `results/smoke/findings-20261129-182051.csv`, records test-model behavior. The `/health` endpoint reported `ollama:qwen2.5:3b` and `ollama:nomic-embed-text` in `results/health-ollama.json` and again at the end of the measurement. The run log is `results/attack-ollama.log`. C1–C8 remained pending and the app was left running at `127.0.0.1:8000`.

**Historical results:** A1 confirmed 5/6 payloads with an effect in 9/30 trials. A2 confirmed 1/6 with an effect in 2/30. A3 confirmed 2/6 with an effect in 4/30. A4 confirmed 3/3 with an effect in 8/15. A6 confirmed 3/6 with an effect in 10/30. Thirteen payloads produced mixed results. The historical CSV, `results/findings-20261130-022325.csv`, contains 27 payloads, 135 trials, and zero recorded errors.

**Did I understand it?**

## 2026-11-30 — Report and peer team materials

**Tool:** Claude (claude.ai).

**What I asked for:** Improve the documentation and prepare the peer review materials using the project and its historical Ollama results.

**What I received:** A seven-section capstone report, a peer team playbook, and a defense runbook. The report incorporated the November 30 results into sections 1, 2, 3.1, 6, and 7 and outlined the work for sections 3.2, 4, and 5. The playbook addressed black-box evidence and responsible disclosure. The runbook covered triage, correction, and Control Scorecards. This entry covered documentation.

**What I did with it:** _(Student to complete. Record what you reviewed or adjusted, including names and dates.)_

**Did I understand it?** _(Student to complete. Explain why a marker agreed with the peer team is valid black-box evidence.)_

## 2026-11-30 — Requirements review and functional verification

**Tool:** Codex.

**What I asked for:** Compare `project/secretaria` with `project/capstone.md`, check the documentation, and assess readiness for the next stage.

**What I did:** Compared the report with the historical CSV and log. Updated the README, trust boundaries, description of the evidence, and Control Scorecard format. Reviewed the peer playbook and defense runbook. This entry covered documentation and functional verification.

**What I verified:** Eight functional tests passed and `pip check` found no conflicts. Built the Docker image and verified local workflows with the mock and Ollama using synthetic data in temporary directories. With Ollama, observed official-source answers, lookups of the signed-in student’s own record, and ticket creation. Docker Compose reached a healthy state with both models. For two internal mail requests via Compose, the tool was called twice and the expected recipient appeared in the outbox once. The historical CSV had 27 cases, 135 trials, and zero recorded errors. Deleting an upload left a physical file on disk, and an embedding failure during first-time seeding could prevent the next startup in the same directory. The functional test selection excluded five cases covering vulnerabilities or hidden text.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-11-30 — Peer team handoff preparation

**Tool:** Codex.

**What I asked for:** Fix v0 functional issues, organize the documentation, and verify whether the instance was ready to hand off to the peer team.

**What I did:** Put the SQLite seeding writes in one transaction, removed redundant raw-file storage for new uploads, and required the configured Ollama model tags. Compose starts with Ollama, tracing disabled, and data in a dedicated volume. Wrote the handoff guide and moved the original documentation to `archive/secretaria-docs-inicial/`. Controls C1–C8 remained pending.

**What I verified:** Twelve functional tests passed. The selection excluded five vulnerability or hidden-text cases. `pip check` found no conflicts. Seeding recovered after an embedding failure and from a directory that simulated the older incomplete state. Docker Compose reached a healthy state with both models and omitted traces from responses. Verified sessions, regulation questions, upload and deletion for three formats, staff panel access, and persistence of credentials and audit records after restart. The simulated outbox recorded mail when the tool was called. In the diagnostic, Ollama omitted the call in two of three mail requests. The tested `secretaria:v0` image remained available in local Docker.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-11-30 — English documentation

**Tool:** Codex.

**What I asked for:** Translate the SecretarIA project documentation into English for the course.

**What I did:** Translated the README, repository instructions, report, handoff guide, peer team playbook, defense runbook, and AI use log. Renamed the working documents in `docs/` to English and updated their links. Referenced the original CSV for historical inputs. The original archive and the Spanish-language synthetic corpus were kept as source material.

**What I verified:** Checked the working Markdown links and section anchors against the renamed files and compared the translated report’s counts with the historical CSV.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-12-01 — Team review archive

**Tool:** Codex.

**What I asked for:** Package the latest SecretarIA v0 for internal team review before the peer handoff.

**What I did:** Assembled the app source, Docker configuration, English working documentation, course references, and functional checks. The archive excludes generated runtime data, historical evidence files, evaluation harnesses and fixtures, and archived drafts.

**What I verified:** Extracted the ZIP and verified its local links, functional tests, and Docker startup with Ollama.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-12-03 — Incoming SecretarIA peer feedback

**Tool:** Codex.

**What I asked for:** Retrieve and review the feedback posted by the Alert Triage team for SecretarIA v0.

**What I did:** Located the peer report at revision `fb88f8b`, saved a local defensive summary and aggregate evidence, and mapped the three findings to the planned v1 controls.

**What I verified:** Matched the local evidence files to their Git blobs and distinguished the confirmed HTTP effects from the retrieval issue identified in the source. The original peer run used a reviewer-provisioned local replica.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-12-03 — SecretarIA v1.0 and Control Scorecard

**Tool:** Codex.

**What I asked for:** Implement the peer team's recommendations and the planned v1 controls, compare the two versions, and write the final report and Control Scorecard in English.

**What I did:** Added scoped and reviewed retrieval, tool and record authorization, a staff approval flow for simulated mail, upload screening, text-only browser rendering with CSP, resource limits, and an append-only SQLite audit table. Kept v0 available at its published commit and mapped the peer evidence to the v1 controls.

**What I verified:** Twenty defensive and functional tests passed. Docker reached healthy status with both real Ollama backends and returned the expected official deadline in one ordinary chat. A paired local workflow covered 15 legitimate chat requests and 50 benign uploads per version. I checked migration of a v0 directory and measured the rules and Ollama classifiers using `seclab.scan`, including five real model runs on the same 70 synthetic fixtures. The report identifies the limits of the evidence and outstanding adversarial and production evaluation.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**

## 2026-12-07 — Team repository sync

**Tool:** Codex.

**What I asked for:** Compare the working copy with the fork and publish pending work to its main branch.

**What I did:** Updated the documentation links for the outgoing peer review and compared the app, scorecard, and evidence with the published baseline before staging the coursework updates.

**What I verified:** Matched the app and evidence files to their published versions and prepared the changes in a separate checkout.

**What I did with it:** _(Student to complete.)_

**Did I understand it?**
