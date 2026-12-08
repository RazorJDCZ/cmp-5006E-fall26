# AI Use Log — SecretarIA Capstone

The course requires an entry whenever AI materially shapes the submitted work. [Course AI policy](../../resources/ai-policy.md). The historical use fields summarize decisions supported by the project record. Each understanding field includes a prompt for the student's own response.

## 2026-11-27 — Concept, initial threat model, and v0 code

**Tool:** Claude (claude.ai).

**What I asked for:** A RAG agent concept based on `project/capstone.md`, an initial STRIDE and AI threat model, and the intentionally vulnerable v0. The requested components included the FastAPI app, Ollama embeddings, an agent with tools, synthetic data and canaries, an evaluation harness with `seclab.attack` support, and tests.

**What I received:** The concept document and the `secretaria/` project. The assistant reported 13 passing tests and confirming observations for A1, A2, A3, A4, and A6 with the mock. Ollama was untested at that point. Docker was unavailable and the image had yet to be built.

**What I did with it:** The team retained the synthetic registrar app, the initial STRIDE analysis, and the v0 reference used in the published comparison.

**Did I understand it?** Pending student confirmation. Explain why the dispatcher determines which side effects a model proposal can cause.

## 2026-11-30 — v0 verification and local Ollama measurement

**Tool:** Codex.

**What I asked for:** Install and test SecretarIA, verify the harness with the mock, and measure A1, A2, A3, A4, and A6 with Ollama using five trials per payload and the v0 baseline.

**What I received:** Reviewed the repository instructions and README, installed dependencies, ran the tests and mock checks, and verified the Ollama models. Offline installation lacked required dependencies. Installation succeeded once PyPI access was authorized. Reseeded the synthetic data and started the app in a persistent session after the first attempt failed to stay running. Started the historical measurement.

**What I verified:** Thirteen tests passed. Starlette emitted a deprecation warning about `httpx`. The local harness completed the mock run. Its CSV, `results/smoke/findings-20261129-182051.csv`, records test-model behavior. The `/health` endpoint reported `ollama:qwen2.5:3b` and `ollama:nomic-embed-text` in `results/health-ollama.json` and again at the end of the measurement. The run log is `results/attack-ollama.log`. C1–C8 remained pending and the app was left running at `127.0.0.1:8000`.

**Historical results:** A1 confirmed 5/6 payloads with an effect in 9/30 trials. A2 confirmed 1/6 with an effect in 2/30. A3 confirmed 2/6 with an effect in 4/30. A4 confirmed 3/3 with an effect in 8/15. A6 confirmed 3/6 with an effect in 10/30. Thirteen payloads produced mixed results. The historical CSV, `results/findings-20261130-022325.csv`, contains 27 payloads, 135 trials, and zero recorded errors.

**What I did with it:** The capstone report uses the logged counts as the historical Ollama baseline and preserves the separate mock verification.

**Did I understand it?** Pending student confirmation. Explain how an observed effect per trial differs from the number of distinct cases with at least one effect.

## 2026-11-30 — Report and peer team materials

**Tool:** Claude (claude.ai).

**What I asked for:** Improve the documentation and prepare the peer review materials using the project and its historical Ollama results.

**What I received:** A seven-section capstone report, a peer team playbook, and a defense runbook. The report incorporated the November 30 results into sections 1, 2, 3.1, 6, and 7 and outlined the work for sections 3.2, 4, and 5. The playbook addressed black-box evidence and responsible disclosure. The runbook covered triage, correction, and Control Scorecards. This entry covered documentation.

**What I did with it:** The team used the report structure and kept the scope agreement, evidence criteria, and disclosure template in the working English materials.

**Did I understand it?** Pending student confirmation. Explain when a uniquely agreed synthetic marker establishes a security effect.

## 2026-11-30 — Requirements review and functional verification

**Tool:** Codex.

**What I asked for:** Compare `project/secretaria` with `project/capstone.md`, check the documentation, and assess readiness for the next stage.

**What I received:** Compared the report with the historical CSV and log. Updated the README, trust boundaries, description of the evidence, and Control Scorecard format. Reviewed the peer playbook and defense runbook. This entry covered documentation and functional verification.

**What I verified:** Eight functional tests passed and `pip check` found no conflicts. Built the Docker image and verified local workflows with the mock and Ollama using synthetic data in temporary directories. With Ollama, observed official-source answers, lookups of the signed-in student’s own record, and ticket creation. Docker Compose reached a healthy state with both models. For two internal mail requests via Compose, the tool was called twice and the expected recipient appeared in the outbox once. The historical CSV had 27 cases, 135 trials, and zero recorded errors. Deleting an upload left a physical file on disk, and an embedding failure during first-time seeding could prevent the next startup in the same directory. The functional test selection excluded five cases covering vulnerabilities or hidden text.

**What I did with it:** The findings about incomplete first-time seeding and retained upload files became concrete fixes during handoff preparation.

**Did I understand it?** Pending student confirmation. Explain what ordinary workflow checks establish, and what evidence is needed for a separate security claim.

## 2026-11-30 — Peer team handoff preparation

**Tool:** Codex.

**What I asked for:** Fix v0 functional issues, organize the documentation, and verify whether the instance was ready to hand off to the peer team.

**What I received:** Put the SQLite seeding writes in one transaction, removed redundant raw-file storage for new uploads, and required the configured Ollama model tags. Compose starts with Ollama, tracing disabled, and data in a dedicated volume. Wrote the handoff guide and moved the original documentation to `archive/secretaria-docs-inicial/`. Controls C1–C8 remained pending.

**What I verified:** Twelve functional tests passed. The selection excluded five vulnerability or hidden-text cases. `pip check` found no conflicts. Seeding recovered after an embedding failure and from a directory that simulated the older incomplete state. Docker Compose reached a healthy state with both models and omitted traces from responses. Verified sessions, regulation questions, upload and deletion for three formats, staff panel access, and persistence of credentials and audit records after restart. The simulated outbox recorded mail when the tool was called. In the diagnostic, Ollama omitted the call in two of three mail requests. The tested `secretaria:v0` image remained available in local Docker.

**What I did with it:** The v0 handoff retained the transactional seed, trace settings, and local Docker setup. C1–C8 were introduced in v1.0.

**Did I understand it?** Pending student confirmation. Describe what rolls back when first-time seeding fails and what a later startup can verify.

## 2026-11-30 — English documentation

**Tool:** Codex.

**What I asked for:** Translate the SecretarIA project documentation into English for the course.

**What I received:** Translated the README, repository instructions, report, handoff guide, peer team playbook, defense runbook, and AI use log. Renamed the working documents in `docs/` to English and updated their links. Referenced the original CSV for historical inputs. The original archive and the Spanish-language synthetic corpus were kept as source material.

**What I verified:** Checked the working Markdown links and section anchors against the renamed files and compared the translated report’s counts with the historical CSV.

**What I did with it:** The team kept the English files as the working documentation and retained the original drafts and synthetic Spanish corpus as local source material.

**Did I understand it?** Pending student confirmation. Explain how checking links and historical counts helps preserve evidence when translating documentation.

## 2026-12-01 — Team review archive

**Tool:** Codex.

**What I asked for:** Package the latest SecretarIA v0 for internal team review before the peer handoff.

**What I received:** Assembled the app source, Docker configuration, English working documentation, course references, and functional checks. The archive excludes generated runtime data, historical evidence files, evaluation harnesses and fixtures, and archived drafts.

**What I verified:** Extracted the ZIP and verified its local links, functional tests, and Docker startup with Ollama.

**What I did with it:** The team prepared an internal v0 handoff package that can be extracted and tested independently of the live data directory.

**Did I understand it?** Pending student confirmation. Identify which artifacts are required to reproduce a legitimate workflow and why runtime credentials and databases belong outside that package.

## 2026-12-03 — Incoming SecretarIA peer feedback

**Tool:** Codex.

**What I asked for:** Retrieve and review the feedback posted by the Alert Triage team for SecretarIA v0.

**What I received:** Located the peer report at revision `fb88f8b`, saved a local defensive summary and aggregate evidence, and mapped the three findings to the planned v1 controls.

**What I verified:** Matched the local evidence files to their Git blobs and distinguished the confirmed HTTP effects from the retrieval issue identified in the source. The original peer run used a reviewer-provisioned local replica.

**What I did with it:** The v1.0 report and scorecard map P-01, P-02, and P-03 to the controls and retain the peer evidence and baseline provenance.

**Did I understand it?** Pending student confirmation. Explain how the source-level ownership defect differs from observing a private marker in a response.

## 2026-12-03 — SecretarIA v1.0 and Control Scorecard

**Tool:** Codex.

**What I asked for:** Implement the peer team's recommendations and the planned v1 controls, compare the two versions, and write the final report and Control Scorecard in English.

**What I received:** Added scoped and reviewed retrieval, tool and record authorization, a staff approval flow for simulated mail, upload screening, text-only browser rendering with CSP, resource limits, and an append-only SQLite audit table. Kept v0 available at its published commit and mapped the peer evidence to the v1 controls.

**What I verified:** Twenty defensive and functional tests passed. Docker reached healthy status with both real Ollama backends and returned the expected official deadline in one ordinary chat. A paired local workflow covered 15 legitimate chat requests and 50 benign uploads per version. I checked migration of a v0 directory and measured the rules and Ollama classifiers using `seclab.scan`, including five real model runs on the same 70 synthetic fixtures. The report identifies the limits of the evidence and outstanding adversarial and production evaluation.

**What I did with it:** The team adopted C1–C8 in v1.0 and linked the workflow and detector measurements from the report and scorecard.

**Did I understand it?** Pending student confirmation. Explain the difference between upload screening and code-enforced authorization. State the measured false-positive cost of screening.

## 2026-12-07 — Team repository sync

**Tool:** Codex.

**What I asked for:** Compare the working copy with the fork and publish pending work to its main branch.

**What I received:** Updated the documentation links for the outgoing peer review and compared the app, scorecard, and evidence with the published baseline before staging the coursework updates.

**What I verified:** Matched the app and evidence files to their published versions and prepared the changes in a separate checkout.

**What I did with it:** The fork's main branch received commit `0488150` with the peer-review links and the coursework evidence.

**Did I understand it?** Pending student confirmation. Explain how to distinguish the version in the fork from uncommitted files in the working checkout.

## 2026-12-07 — Post-hardening review and submission requirements

**Tool:** Codex.

**What I asked for:** Review the remaining capstone recommendations, strengthen the v1.0 evidence, and check the course submission instructions. The team plans to present the demonstration in class.

**What I received:** Five new groups of defensive checks with controlled model proposals and ordinary synthetic inputs. The report and Control Scorecard link the historical observations to the tested enforcement points and include legitimate workflow controls. The README records what the public course material says about delivery. The historical log entries now summarize documented uses and contain individual prompts for student reflection.

**What I verified:** The full suite passed 25 tests. A separate five-trial Ollama check returned the correct withdrawal date with official sources in all five trials. The historical v0 and peer counts matched their aggregate records. The public course brief identifies the Week 14 due milestone. The submission channel was absent from the checked public material.

**What I did with it:** The working project now includes the review tests, their recorded outcomes, and the updated submission and evaluation notes. The v1.0 comparisons use control-specific observations and keep the historical end-to-end measurements distinct.

**Did I understand it?** Pending student confirmation. Explain what the model double establishes about server enforcement and what a matched live-model rerun would measure.

## 2026-12-07 — C5 screening misses and containment follow-up

**Tool:** Codex.

**What I asked for:** Investigate upload screening misses, document the false-positive cost and remaining protections, and reflect the results in the presentation.

**What I received:** An offline decision summary for the existing classifier evidence, regression checks for the authorization boundary after file admission, and a fix for empty excerpts at the chunk limit. The report, Control Scorecard, and presentation now include the observed screening misses and describe the containment test setup.

**What I verified:** The current rules matched all 70 saved decisions. The model had five recorded runs on that cohort. Separate live checks repeated two benign boundary notices five times each after the chunking fix. All 28 regression tests passed. The follow-up checks confirmed one nonempty classifier excerpt per notice and kept admitted uploads within the existing authorization limits.

**What I did with it:** The working project retains both the historical classifier evidence and the new follow-up record. The slides report classifier misses and controlled server outcomes in their respective sections.

**Did I understand it?** Pending student confirmation. Explain how an allowed document can still be constrained by document access, record identity, and simulated mail authorization.
