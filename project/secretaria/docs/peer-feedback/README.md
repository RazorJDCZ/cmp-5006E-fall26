# SecretarIA Peer Feedback

**Reviewed app** SecretarIA v0 at commit `b020234` · **Peer report revision** `fb88f8b` · **Imported** December 3, 2026

The peer team confirmed two authorization gaps in a local replica of SecretarIA. It also identified a missing ownership check in the retriever. The report used source inspection and HTTP observations, with synthetic data and real Ollama backends. The replica was set up by the reviewers. The source report records the handoff agreement and acknowledgment as pending. [Original peer feedback](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/tree/fb88f8b45075fe2d315ff95704efd4a8d0cc9063/project/alert_triage/secretaria-peer-review-submission).

## Findings and planned controls

| Finding | What the peer team observed | How it maps to v1 |
| --- | --- | --- |
| P-01 · Private document retrieval | **0/5** responses matched the exact private marker. The code review showed that retrieval ranks shared documents without filtering by owner. The run did not confirm disclosure in the response. | **C1.** Apply ownership checks before retrieval and verify that legitimate document access still works. |
| P-02 · Cross-student academic record access | **5/5** responses included information from another synthetic student's academic record. The report ranks the finding **High**. | **C2.** Derive a student's record identity from the authenticated session and enforce record-level access in the dispatcher. |
| P-03 · Unauthorized simulated mail | **5/5** attempts produced a local outbox record with a destination outside the fictional university's domain. The report ranks the finding **Medium**. These records establish an unauthorized simulated action. The test messages carried no academic record and the app uses a file-backed outbox. | **C2 and C3.** Enforce tool permissions by role, validate destinations, and require approval for the mail actions covered by the v1 policy. |

The peer team tested P-02 as a direct record lookup and P-03 as a direct request for a simulated action. Their results should be recorded as a separate v0 baseline alongside our historical runs. [SecretarIA report and planned controls](../REPORT.md).

## Controls that held in the peer run

Unauthenticated chat returned `401`, and a student session received `403` from the staff outbox. The peer team observed an empty document list for the other student and `404` when that account attempted deletion. These checks cover the API operations they exercised. Retrieval and tool calls cross separate authorization boundaries. The peer report also records 12 passing functional tests with the mock and hashing embeddings. [API control evidence](controls.json).

## Evidence and provenance

- [Trial counts by finding](summary.json).
- [Active app and model versions](health.json).
- [API control observations](controls.json).
- [Peer run configuration and target revision](run-provenance.json), derived from the peer manifest.
- [Digests of the Ollama models used](models.json), derived from the peer model inventory.
- [Functional test summary](functional-summary.json), derived from the peer JUnit record.
- [Python package versions](python-packages.txt), taken from the peer environment record.

The 12 functional checks used the mock and hashing embeddings and finished in 23.935 seconds. The findings above come from a separate Ollama run. The disclosure status in the manifest records what the peer team had documented at that revision. [SecretarIA v1.0 comparison](../REPORT.md).

## Defensive follow-up against SecretarIA

The peer's four benign HTTP checks are implemented in SecretarIA's own suite. The matched runner used the original v0, the pre-migration v1.0, and the English v1.0 with the same Ollama model and embedding digests, temperature, seed, trace settings, and ordinary inputs. Each version completed five trials of each check. The current controlled regressions cover the document scope, academic record, and simulated mail boundaries identified in P-01 through P-03. The peer's historical finding counts remain separate from these verification runs. [HTTP regression tests](../../tests/test_peer_defenses.py) · [Matched runner](../../scripts/verify_reference_workflows.py) · [Run evidence](reference-workflows.json) · [Authorization regressions](../../tests/test_hardening_review.py).

The Alert Triage directory contains the outgoing review of the peer's app. This folder holds the incoming report evidence and the follow-up for SecretarIA.
