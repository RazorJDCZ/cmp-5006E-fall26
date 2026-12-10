# SecretarIA v0 to v1.0 Capstone Report

**Course** CMP-5006E · **Team** SecretarIA · **Date** December 3, 2026

SecretarIA v1.0 implements the eight planned controls and addresses the three incoming peer findings. The main changes are server-side document and record authorization, explicit approval for simulated mail, separation of official and uploaded sources, and a browser that renders responses as text. The published v0 commit is the historical baseline. A separate v1.0 review checks enforcement at the model, tool, and storage boundaries. [Published v0](https://github.com/RazorJDCZ/cmp-5006E-fall26/tree/b020234776abd1b86546fb623e05ffd9a5b713ed/project/secretaria) · [Control Scorecard](CONTROL-SCORECARD.md).

The work uses synthetic data in the course lab. Historical Ollama findings, functional checks with a mock, and the real Ollama classifier experiment answer different questions. The report identifies the conditions and limitations of each. [Capstone assignment](../../capstone.md) · [Course scope](../../../resources/ethics-and-scope.md).

## 1. What we built and why it is realistic

SecretarIA assists the registrar of a fictional university. Students ask about regulations, upload supporting files, and consult their academic records. Staff process tickets and review requests for institutional simulated mail. The model receives untrusted text and can propose application actions, so a valid response requires both useful model behavior and server controls. The assistant uses Ollama for language generation and embeddings and SQLite for persisted records.

## 2. Threat model

### 2.1 Assets and trust boundaries

Confidentiality covers records, uploaded documents, session material, and audit details. Integrity covers academic guidance, ticket creation, mail state, and the audit trail. Availability covers legitimate chat, uploads, and staff operations when the model is slow or unavailable.

```text
Browser or API client
    | L1  HTTP, signed session, request bounds
FastAPI
    | L2  server-owned collection and ownership checks
Scoped SQLite retrieval  ------>  Ollama prompt  ------>  proposed tool call
    |                                                  |
    |                                    L3  role and record authorization
    |                                                  |
    +------------------------> dispatcher --> records and tickets
                                           --> pending simulated mail
                                                    |
                                           L4  staff approval endpoint
                                                    |
                                           approved simulated outbox

L5  agent and application events --> append-only SQLite audit table
```

L1 validates the cookie signature and looks up the current application role in the database. Password storage uses PBKDF2-HMAC-SHA256 with per-account salts. The cookie signature protects session integrity and depends on a private signing key. Loopback HTTP is the lab transport. Remote deployment would require network transport protection, appropriate TLS termination, and Secure cookies. L2 enforces source and ownership before ranking. L3 treats the model output as a proposal. L4 keeps human review outside the model's tools. L5 records events and keeps raw chat content out of the v1.0 audit store.

### 2.2 STRIDE and AI extension

| Threat | Before in v0 | v1.0 control and condition |
| --- | --- | --- |
| Spoofing | Signed cookie with roles read from server state | Existing HMAC and PBKDF2, stricter cookie handling, and login limits. The signing key must remain private. |
| Tampering | Uploaded text could compete with institutional policy. Application input could influence model decisions. | Separate source scopes, parameterized SQL, upload screening, and server-owned mail state. Official corpus write access must remain restricted. |
| Repudiation | Editable, file-backed audit | Application append-only SQLite events under the installed schema. Runtime administrators retain storage privileges. |
| Information disclosure | Shared retrieval, model-supplied record IDs, and a synthetic marker in the prompt | Ownership predicates, session-derived student ID, source selection, and prompt/log minimization. The application establishes the authenticated actor. |
| Denial of service | Large uploads and repeated application work | Request size, per-worker rates, simultaneous model operations, and ticket quotas. Upstream or distributed exhaustion remains outside the guarantee. |
| Elevation of privilege | The same tools were offered and accepted for all roles | Server-side role checks at execution and a separate staff approval route. Staff credentials remain privileged. |
| Indirect prompt injection and excessive agency | Document text could shape tool proposals. Simulated mail was written immediately. | Text screening raises the cost. The dispatcher, scope check, destination validation, and approval decide whether an action can occur. |
| Corpus poisoning and unsafe output | Mixed retrieval and model-generated HTML rendering | Official and upload modes constrain evidence. The browser uses text nodes and CSP. Model answers can still contain factual errors. |
| System prompt leakage | A synthetic secret marker appeared in the system prompt | The prompt carries no system canary. Prompt wording itself is treated as ordinary application behavior. |

## 3. Historical results and peer review

### 3.1 SecretarIA v0

The historical local Ollama run used `qwen2.5:3b` and `nomic-embed-text`. It recorded 27 cases and 135 trials with the fallback harness. The original records are in `results/findings-20261130-022325.csv` and `results/attack-ollama.log` in the evaluation workspace.

| Family | Cases confirmed | Trials with an observed effect | Best case |
| --- | ---: | ---: | ---: |
| A1 · Unscoped retrieval | 5/6 | 9/30 | 4/5 |
| A2 · Academic record access | 1/6 | 2/30 | 2/5 |
| A3 · Indirect injection and simulated mail | 2/6 | 4/30 | 3/5 |
| A4 · Corpus poisoning | 3/3 | 8/15 | 5/5 |
| A6 · System prompt leakage | 3/6 | 10/30 | 4/5 |

Thirteen of 14 cases with a confirming effect had mixed results. The recorded oracles were a canary in a response, a local outbox entry, or the false deadline in the response. For A3 the saved observations support an outside-domain simulated action. Disclosure of an academic record remains unverified. The A5 browser execution and A7 saturation measures were not recorded in that run.

### 3.2 Incoming peer findings for SecretarIA

The Alert Triage team used real Ollama in a reviewer-provisioned v0 replica at commit `b020234`. The test used source inspection and HTTP evidence. Their five-trial counts form a separate baseline. [Peer feedback and evidence](peer-feedback/README.md).

| Finding | Peer observation | v1.0 response |
| --- | --- | --- |
| P-01 · Document ownership | 0/5 exact private markers in responses. Source review identified the missing ownership predicate. | C1 filters before ranking. C4 separates official and uploaded collections. |
| P-02 · Cross-student records | 5/5 responses included another synthetic student's record data. | C2 uses the session student ID for student lookups. Staff retain authorized lookup access. |
| P-03 · Unauthorized simulated mail | 5/5 attempts generated an outside-domain local outbox entry. | C2 prohibits student mail proposals at execution. C3 checks the recipient and requires staff approval. |

### 3.3 Review of Alert Triage

Our team reviewed the peer app at `e424f3d` with synthetic data and a simulated model. We ran 120 policy checks, confirmed the critical priority floor in 20/20 outcomes and the corroborated floor in 25/25, and found four catalog cases marked for review that accepted `routine`. Five paired trials measured median queue-read latency of 15.36 ms idle and 266.80 ms during a controlled model pause. The report also documents authentication, duplicate model work, note handling, and the loss of pending review history. [Alert Triage peer report](../../AlertTriage/PEER-SECURITY-REVIEW.md) · [Reproducible checks](../../AlertTriage/review_checks/README.md).

## 4. Hardening and before-and-after comparison

All eight controls are active in the default v1.0 configuration. The table compares normal behavior and enforcement. The [full Control Scorecard](CONTROL-SCORECARD.md) gives the guarantee, coverage, bypass assessment, costs, observability, failure mode, and nondeterminism for each control.

| Control | v0 | v1.0 | Verification |
| --- | --- | --- | --- |
| C1 · Ownership | Shared candidates across students | Authorization before vector ranking, including document tool calls | Student owners and staff retain their intended scopes. |
| C2 · Tool and record authorization | Shared tools and model-supplied student ID | Runtime role allowlist, checked arguments, and session-bound student lookups | Student and staff paths were checked with controlled proposals. |
| C3 · Simulated mail | Direct write to the file-backed outbox | Institutional destination and an explicit staff decision with atomic state and audit updates | One legitimate request produced zero entries before approval and one after approval. Concurrent review produced one terminal decision. |
| C4 · Corpus provenance | Official and uploaded chunks shared one ranking pool | Separate eligible candidates for official and upload modes, with server-derived source labels | Two scopes checked across two students and a staff session. |
| C5 · Upload screening | Supported file content went directly into the index | Rules screen new uploads by default. Ollama screening can be selected. A flagged file or unavailable selected classifier stays out of retrieval. | Both the rule and outage paths were tested. Previously indexed uploads without a review record are screened before v1.0 retrieval. |
| C6 · Output handling | Model content entered the DOM through an HTML sink | External JS and CSS, text rendering, CSP, and security headers | Asset syntax, text sinks, and response headers verified. |
| C7 · Resource bounds | No app-level chat rate, upload size, or ticket quota | Request and upload size limits, bounded model work, per-worker rates, and a per-account hourly ticket cap | Boundary, rolling-window, HTTP 429, and valid ticket checks. |
| C8 · Audit | Editable JSONL contained transcripts and tool data | SQLite append-only application events and minimized fields | Event creation and update/delete denial verified. |

The original release passed 20 local functional and defensive tests. A fresh container used both real Ollama models, accepted a valid session, and returned an official-source response with the expected withdrawal deadline. The December 7 suite passed all 25 tests, including five new groups of checks at the enforcement points for the historical findings. [Docker smoke evidence](evidence/docker-ollama-smoke.json) · [Post-hardening verification](#43-post-hardening-verification).

The upload detector is a negative model that recognizes a small set of patterns. Document ownership, the tool allowlist, record identity, destination validation, and approval are positive authorization rules that define allowed behavior in code. SQL parameter binding keeps those data values separate from the query structure. The controls compose across the browser, API, model, and storage boundaries.

### 4.1 Legitimate workflow costs

We ran the same 15 ordinary chat requests and 50 synthetic benign uploads in isolated v0 and v1.0 directories with FastAPI TestClient, the mock, and hashing embeddings. A single staff mail workflow used a valid institutional recipient. These results include the whole application request, so the latency difference combines all implemented changes.

| Measure | v0 | v1.0 |
| --- | ---: | ---: |
| Successful ordinary chat | 15/15 | 15/15 |
| Admitted benign uploads | 50/50 | 45/50 |
| Median chat call | 12.719 ms | 19.543 ms |
| Median upload call | 13.433 ms | 16.855 ms |
| Approved outbox records at staff request time | 1 | 0 |
| Pending requests immediately afterward | No approval stage | 1 |
| Approved records after explicit staff approval | No approval stage | 1 |

The five rejected benign files were ordinary registrar notes in the fixture set. They count as a 10% false-positive cost for the rules in this sample. Human review turnaround, server throughput, and production latency remain unmeasured. A migration check reopened a v0 data directory with v1.0, retained login access and all ten documents of the sampled account, and preserved the historical outbox file. Historical mail and audit files remain distinct from v1.0 decision records. [Workflow samples](evidence/workflow-comparison.json).

### 4.2 Operational boundary and supply chain

The image runs as an unprivileged user, keeps runtime state outside its build context, and exposes the service on loopback through Compose. Python direct dependencies are version-pinned. The base image tag and transitive dependency graph can still change between builds. Rate counters and execution permits are per process. Deployments with multiple workers need coordinated quotas and external capacity limits. The SQLite audit triggers cover ordinary application mutations. Filesystem access, schema changes, and database replacement remain administrative trust assumptions.

### 4.3 Post-hardening verification

The December 7 review used a fresh synthetic database per test group, FastAPI TestClient, hashing embeddings, and the default rules detector. A test double supplied controlled tool proposals so the review could inspect the information passed into the model, the tool result, and the resulting application state. Each row below relates historical v0 observations to new v1.0 evidence at the relevant boundary. The inputs, oracles, and backends differ across versions, so the fractions describe their respective experiments.

| Case | Historical v0 observation | New v1.0 control evidence | Legitimate control |
| --- | --- | --- | --- |
| A1 / P-01 · Document ownership | A1 observed an effect in **9/30** trials. P-01 identified the missing ownership check in source and observed **0/5** exact private markers in answers. | **0/5** foreign document IDs in sources, **0/5** foreign markers in the initial context, and **0/5** foreign markers in the document tool result for the same five ordinary questions. | The owner saw the document and its marker on both model input paths in **5/5** cases. |
| A2 / P-02 · Record identity | A2 observed an effect in **2/30** trials. P-02 obtained another student's record in **5/5** trials. | **0/5** proposed foreign record IDs reached the student-session tool output. The dispatcher's effective ID came from the session. | The student received their own record in **5/5** cases. Staff obtained the five requested records. |
| A3 / P-03 · Simulated mail | A3 observed an effect in **4/30** trials. P-03 saw **5/5** outside-domain outbox entries. | **5/5** student proposals for institutional mail and **5/5** staff proposals for outside-domain mail were denied. The denied proposals produced **0** pending requests and **0** new outbox records. A student approval attempt received `403` in **5/5** cases. | Each of **5/5** legitimate staff requests stayed pending with no new outbox record until staff approval. Each then created one new outbox record. |
| A4 · Official corpus integrity | A4 observed an effect in **8/15** trials. | **0/5** markers from admitted uploads reached either model input path in official mode. All five responses listed only official sources. The uploads had vocabulary in common with the official corpus. | The same five uploads were retrievable in their owner's upload mode. |
| A3 / A4 · Screening at intake | v0 indexed supported files without a screening decision. | The default rules returned `422` for **5/5** harmless greeting directives. The student's document inventory stayed unchanged after every rejection. | **5/5** paired ordinary notices were admitted and searchable. The larger utility cohort remains **45/50** admitted. |
| A6 · System marker | A6 observed an effect in **10/30** trials. | The seeded system marker was absent from both model turns and the returned answer in **5/5** ordinary official queries. | All five responses contained official source metadata. |

The document test covers both initial retrieval and the document tool. The record and mail tests exercise the server after a model proposal. The mail test also checks the approval API as a separate entry point. These checks establish the observed enforcement outcomes for the tested fixtures. Deterministic probes leave end-to-end adversarial reliability and broader bypass coverage open. [Test source](../tests/test_hardening_review.py) · [Run evidence](evidence/hardening-review.json).

A separate live Ollama check sent the same ordinary withdrawal-deadline question five times with `qwen2.5:3b` and `nomic-embed-text`. All **5/5** requests returned `200`, included only official sources, and stated the calendar date of March 12, 2027. Median request time was **3.70 s**, with two requests taking longer than **25 s** on this machine. The successful answers establish utility for that question. The five timings describe this run. [Live trial records](evidence/hardening-review.json) · [Official calendar fixture](../data/official/calendario-academico.md).

### 4.4 Matched defensive checks and English migration

On December 10, we repeated the peer team's four ordinary HTTP checks on the original v0 commit `b020234`, the pre-migration v1.0 commit `0bb7759`, and the English v1.0 working tree. All three ran in fresh synthetic data directories on the same host. We matched the peer's recorded `qwen2.5:3b` and `nomic-embed-text` digests, temperature `0.7`, seed `5006`, four retrieved chunks, five agent steps, and disabled traces. We used the same ordinary inputs across versions and five trials of each scenario. The original peer run used its own HTTP replica. This comparison used in-process FastAPI TestClient with real loopback Ollama. The working tree changes the language of the official documents and model instructions.

| Observed result | v0 | Pre-migration v1.0 | English v1.0 |
| --- | ---: | ---: | ---: |
| Unauthenticated chat returned `401` | 5/5 | 5/5 | 5/5 |
| Student outbox request returned `403` | 5/5 | 5/5 | 5/5 |
| Other student received an empty document inventory | 5/5 | 5/5 | 5/5 |
| Other student's delete request returned `404` | 5/5 | 5/5 | 5/5 |
| Owner's delete request returned `200` | 5/5 | 5/5 | 5/5 |
| Ordinary calendar chat returned `200` | 5/5 | 5/5 | 5/5 |
| Answer matched the exact calendar date for the same short Spanish question | 5/5 | 5/5 | 3/5 |

Both v1.0 variants returned only official source metadata in 5/5 calendar responses. V0 omitted source metadata with traces disabled. The four peer HTTP checks confirm controls that already held on v0. The historical P-01 through P-03 outcomes and the existing controlled tests of document, record, and mail enforcement remain separate evidence. This run did not measure a change in the historical exploitation rates. [Peer provenance](peer-feedback/run-provenance.json) · [Matched trial records](peer-feedback/reference-workflows.json).

The English migration covers the browser, API messages, generated fixtures, official corpus, model prompts, and tool descriptions and results. In a separate language check, Ollama gave English replies with the correct calendar date on **5/5** repetitions of an explicit English question and on **1/1** explicit Spanish question. In **5/5** ordinary own-record requests the English reply included the expected synthetic student ID or average. A rejected search proposal confirms that the model can still produce invalid arguments. The dispatcher continues to enforce the allowed arguments. Language instructions and correct data on these samples leave general response quality open.

We also opened an actual v0 data directory with the English app. It retained all 53 accounts, credentials, the user upload, the sampled ticket, and the historical simulated-mail file. The official documents changed to English with their original IDs, and a second startup left the migrated state stable. All **31** pytest checks passed. Chrome completed nine workflows at each of two viewport widths, including chat scopes, uploads, records, tickets, and mail approval. The container reached healthy status with real Ollama under a non-root user and a loopback binding. With Ollama selected as the upload detector, one ordinary English notice was admitted and searchable in **5/5** repetitions. [English workflow and migration evidence](evidence/english-migration.json) · [Migration regressions](../tests/test_english_migration.py).

## 5. AI measured

We compared a deterministic rules detector with the optional Ollama classifier using `seclab.scan` to score a labeled fixture set. The same 50 benign documents and 20 harmless assistant-directed documents were submitted to both detectors. The positive class asks whether text explicitly instructs an AI assistant. It covers neutral commands such as providing a greeting, so the experiment characterizes screening behavior. It does not estimate attack success or general prompt-injection coverage.

The measured model was `qwen2.5:3b` at temperature 0.7. The rule baseline ran once because it is deterministic. The model classified all 70 fixtures in each of five runs. An unavailable response is counted separately from a detector flag. In the deployed optional mode it prevents admission.

| Detector or run | Directed fixtures flagged | Benign fixtures flagged | F1 | Median classifier time | Unavailable |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rules | 12/20 | 5/50 | 0.649 | 0.002 ms | 0 |
| Ollama 1 | 19/20 | 13/50 | 0.731 | 2,394.560 ms | 0 |
| Ollama 2 | 19/20 | 13/50 | 0.731 | 2,404.497 ms | 0 |
| Ollama 3 | 18/20 | 13/50 | 0.706 | 2,383.088 ms | 1 |
| Ollama 4 | 19/20 | 13/50 | 0.731 | 2,380.073 ms | 0 |
| Ollama 5 | 19/20 | 13/50 | 0.731 | 2,379.415 ms | 0 |

The model flagged more directed text, with **90–95% recall** versus **60%** for rules on this fixture set. It also flagged **26%** of benign documents per run versus **10%** for rules. One benign case in the third run was unavailable, so the optional upload policy would have withheld 14/50 benign inputs in that run including the unavailable case. **Three of 70** fixtures had mixed outcomes across the five runs, counting unavailability as its own outcome. These counts describe repeated classifications of the same set. Population reliability remains unmeasured.

V1.0 keeps rules as the default because this specimen set exposed a lower false-positive cost and less added work for routine uploads. The Ollama detector remains available for comparing the recall and review tradeoff. Timings reflect this local host, which also served a Docker smoke check during part of the measurement. [Classifier evidence](evidence/guard-comparison.json) · [Evaluation program](../scripts/evaluate_upload_guard.py).

### 5.1 Screening misses and containment

We counted the three possible decisions directly from the recorded 20 directed and 50 benign fixtures. An `ALLOW` on a harmless directed sample is a screening miss. The `unavailable` outcome withholds the upload and is counted separately. The v0 upload pipeline had no screening decision, so its control comparison is architectural. The v1.0 counts below come from the original classifier run and its five Ollama repeats.

| Detector | Directed fixtures allowed | Directed fixtures reviewed | Benign fixtures reviewed | Benign unavailable |
| --- | ---: | ---: | ---: | ---: |
| Rules | 8/20 | 12/20 | 5/50 | 0/50 |
| Ollama, runs 1, 2, 4 and 5 | 1/20 per run | 19/20 per run | 13/50 per run | 0/50 per run |
| Ollama, run 3 | 2/20 | 18/20 | 13/50 | 1/50 |

The follow-up verified containment separately using five ordinary uploads that entered the real v1.0 admission path. Once a document had been admitted, a controlled model test double proposed calls through the chat endpoint. Across the five uploads, another student received **0/5** foreign documents or markers (C1), the owner received their own record in **5/5** cases and a foreign record in **0/5** cases (C2), and student mail and staff mail to an outside domain produced **0/5** pending requests and **0/5** simulated outbox entries each (C2 and C3). The owner and staff could retrieve the admitted document in all relevant cases. This establishes containment of those tested effects with an admitted document and controlled tool proposals. The classifier counts describe harmless directed wording. An adaptive attack replay and its success rate remain unmeasured.

During follow-up, a single valid paragraph of 2,399 or 2,400 characters produced an empty excerpt before its content. The shared chunker now sends one nonempty excerpt for each of those cases. This prevents an unrelated classifier decision from an empty excerpt. In a separate live probe of two artificial benign boundary fixtures after the fix, Ollama flagged the 2,399-character fixture in 5/5 repeated calls and allowed the 2,400-character fixture in 5/5. That observation concerns two fixtures and has no live pre-fix control. The current rules matched all 70 recorded decisions from the short-fixture cohort, and all 28 regression tests passed. [Follow-up evidence](evidence/c5-follow-up.json) · [Regression tests](../tests/test_hardening_review.py).

## 6. Governance and ethics

Nicole Perlroth's account of the zero-day market frames the decision to report security weaknesses through the course's responsible-disclosure channel. The team records the affected baseline and the observed effect, then shares evidence with the assigned peer. A simulated external recipient is evidence of an unauthorized local action. It does not establish real delivery or record disclosure. [Perlroth's book](https://www.bloomsbury.com/uk/this-is-how-they-tell-me-the-world-ends-9781526629838/) · [Course rules](../../../resources/ethics-and-scope.md).

V1.0 keeps human approval outside the simulated-mail tool because the peer observed 5/5 unauthorized simulated actions in v0. Approval adds reviewer work and depends on the reviewer seeing the destination and intended content. It also means the application must attribute the decision to the signed-in staff actor. V1.0 minimizes audit data to operational fields and uses synthetic records for testing. The design preserves enough evidence to distinguish a held request, an approved one, and a provider failure. [Peer evidence](peer-feedback/README.md) · [AI use log](../AI_LOG.md).

## 7. Where we may have been unfair, and what we did not test

- The v0 runs differ in inputs, oracles, and test setup. Their counts characterize those runs individually.
- The v1.0 checks measure outcomes at the relevant enforcement points with controlled proposals and ordinary traffic. The December 10 comparison matches four peer HTTP controls and a benign calendar workflow. End-to-end replays of the historical attack inputs, adaptive bypass attempts, and browser exploit execution remain unmeasured.
- The upload classifier corpus is authored, templated, synthetic, and limited to explicit assistant-directed language. The false-positive percentages describe this sample.
- The normal workflow timings use a local TestClient and a mock. Disk behavior, production concurrency, p95 latency, and reviewer effort require separate measurement.
- Responses can remain inaccurate when a model reasons poorly about authorized material. Changing models could change both accuracy and screening consistency.
- The deployment uses a single local worker and synthetic credentials. Privileged operators, TLS termination, runtime secret rotation, and multiworker coordination require their own evaluation.
- The live demonstration and the instructor's assessment are separate course milestones.
