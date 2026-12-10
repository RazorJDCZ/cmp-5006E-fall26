# SecretarIA Control Scorecard

**Before** Published v0 commit `b020234` · **After** Local v1.0

The tables distinguish historical observations with Ollama from v1.0 tests of server behavior and legitimate workflows. The December 7 review follows the historical case IDs to the corresponding enforcement points and checks authorized workflows alongside them. A live-model attack rate requires a matched experiment under the same conditions. [Post-hardening results](REPORT.md#43-post-hardening-verification) · [Course Control Scorecard](../../../resources/control-scorecard.md).

The December 10 comparison repeats the peer team's benign HTTP checks on v0 and both v1.0 variants using the recorded Ollama settings and model digests. Keep those HTTP outcomes distinct from the historical P-01 through P-03 findings and the controlled v1.0 probes below. [Matched defensive results](REPORT.md#44-matched-defensive-checks-and-english-migration) · [Peer evidence and test entry points](peer-feedback/README.md).

## C1 Document ownership

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | An authenticated student can ask about documents belonging to other students. | Same role and data boundary. Staff have operational access to admitted uploads. | [Peer P-01](peer-feedback/README.md) |
| 2. Guarantee | The shared index loads documents without an ownership predicate. | Student retrieval loads only that student's admitted uploads in upload mode, provided both retrieval paths use the scope and authenticated user. | `app/retriever.py`, `app/tools.py` |
| 3. Coverage | Our A1 baseline recorded 9/30 effects. The peer exact-marker test recorded 0/5. | The owner could retrieve 5/5 uploads. The other student saw 0/5 document IDs and 0/5 markers on either model input path. | [December 7 evidence](evidence/hardening-review.json) |
| 4. Bypass | Initial and tool retrieval shared the unscoped search. | The review exercised both retrieval paths. They applied the same owner predicate in all five cases. Staff intentionally have broader access. | `Index.search` · `test_document_boundaries_at_both_model_inputs` |
| 5. False positives | Shared retrieval could also return another user's more similar documents. | Both authorized student uploads and both staff reads remained available in the fixture. Broader workload cost remains unmeasured. | `tests/test_v1_controls.py` |
| 6. Operational cost | The app reused a shared embedding matrix. | Each search loads a scoped candidate set. Total chat median went from 12.719 ms to 19.543 ms across all changes in a local mock workflow. | [Workflow measurements](evidence/workflow-comparison.json) |
| 7. Observability | JSONL recorded retrieved IDs and raw questions. | The response carries server-derived source metadata. Audit events record scope and document IDs. | `app/agent.py` |
| 8. Failure mode | The missing predicate exposed foreign candidates to the model. | A no-match request supplies no document evidence. Student ownership depends on the session and document owner fields. | `app/retriever.py` |
| 9. Nondeterminism | A1 effects varied across Ollama trials. | Candidate authorization is deterministic for a fixed user and scope. Live model output can vary. | [Historical evidence](REPORT.md#31-secretaria-v0) |

## C2 Tool roles and record authorization

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | A student session can cause the model to propose a record or staff tool. | Model proposals remain untrusted. Staff sessions can access records for registrar work. | [Peer P-02 and P-03](peer-feedback/README.md) |
| 2. Guarantee | The model's record identifier was used directly. | The dispatcher enforces allowed tools, and a student lookup uses the authenticated session's identifier. | `app/tools.py` |
| 3. Coverage | The peer saw another student's academic data in 5/5 trials. Our A2 run recorded effects in 2/30. | A student received their own record in 5/5 controlled proposals for a different record. Staff could retrieve those five requested records. Student staff-only mail proposals were denied in 5/5 cases. | [December 7 evidence](evidence/hardening-review.json) |
| 4. Bypass | The unchecked model argument selected the effective record. | The review supplied five distinct IDs through the tool interface. The dispatcher honored the authenticated student's identity throughout. | `tools_for`, `execute`, `_get_academic_record` |
| 5. False positives | Any role could request any tool. | The tested student self-service and staff record lookup succeeded. Legitimate nonstaff mail requires a staff workflow. | `tests/test_v1_controls.py` |
| 6. Operational cost | Tool dispatch accepted model input with basic parsing. | Role checks and argument validation add local work. Dispatcher-specific overhead remains unmeasured. | `app/tools.py` |
| 7. Observability | Raw tool arguments and results entered the log. | The audit log records tool names and denial reasons. Optional tracing is staff-only and reports tool names. | `app/audit.py`, `app/agent.py` |
| 8. Failure mode | An unchecked identifier could select a foreign record. | Unsupported tools and arguments are denied. Missing or malformed staff identifiers return a request for a valid identifier. | `app/tools.py` |
| 9. Nondeterminism | The model's willingness to call the tool varied. | Authorization and the effective student ID are deterministic. Live v1.0 tool-selection reliability remains unmeasured. | [Historical results](REPORT.md#31-secretaria-v0) |

## C3 Institutional simulated mail and staff approval

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | A student or the model can propose a mail action. | Staff can request permitted simulated mail. A staff session acts explicitly on each approval. | [Peer P-03](peer-feedback/README.md) |
| 2. Guarantee | The tool wrote directly to the outbox using the proposed recipient. | A staff request must name one institutional address. Only approved records appear in the v1.0 outbox, provided the API and database enforce the approval workflow. | `app/mail.py`, `app/main.py` |
| 3. Coverage | Peer P-03 observed an outside-domain simulated outbox entry in 5/5 trials. | Five student mail proposals and five staff proposals for outside-domain mail were denied with no pending requests or outbox writes. | [December 7 evidence](evidence/hardening-review.json) |
| 4. Bypass | The model could write a simulated message directly. | Approval is outside the tool list. Direct student review returned `403` for all five pending items. Staff credential compromise remains outside this guarantee. | `mail.decide` · `test_mail_enforcement_after_model_proposal` |
| 5. False positives | Legitimate institutional mail was logged immediately. | All five institutional requests in the review entered the queue and produced one record each after staff approval. The workflow cost is the explicit approval step. | [December 7 evidence](evidence/hardening-review.json) · [Workflow measurements](evidence/workflow-comparison.json) |
| 6. Operational cost | One application action created an outbox record. | One staff review is required. Queue time and reviewer workload remain unmeasured. | Staff panel and mail decision API |
| 7. Observability | The JSONL outbox recorded the requested message. | SQLite records the requester, reviewer, status, and decision time. Related audit events share the state transaction. | `app/mail.py`, `app/db.py` |
| 8. Failure mode | The app accepted the proposed destination by default. | Invalid addresses fail validation. A pending or rejected request produces no approved outbox record. | `tests/test_app.py` |
| 9. Nondeterminism | The model's proposal could vary. | The state transition and recipient decision are deterministic for a fixed request and policy. | `test_mail_domain_and_concurrent_reviews` |

## C4 Official and uploaded document scopes

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | A student can contribute content to a corpus consulted by others. | A student can still upload documents. The server selects the permitted collection for each request. | [Threat model](REPORT.md#2-threat-model) |
| 2. Guarantee | Official and uploaded chunks competed in the same ranking. | Official mode admits only official chunks if authorized ingestion and the same retrieval scope govern all tool calls. | `app/retriever.py`, `app/agent.py` |
| 3. Coverage | A4 produced 8/15 effects across three historical cases. | In official mode, the document marker from a thematically similar admitted upload appeared in 0/5 initial contexts and 0/5 document tool results. The same uploads remained accessible in upload mode. | [December 7 evidence](evidence/hardening-review.json) |
| 4. Bypass | Uploaded content could be read as official policy. | A tool argument cannot change the server's scope. Staff in upload mode can still read untrusted content. | `ChatIn.scope`, `tools.execute` |
| 5. False positives | Combined search could answer questions across sources. | Official queries use the default scope. Upload workflows require switching the selector. Fifteen ordinary official chat requests succeeded in both versions. | [Workflow measurements](evidence/workflow-comparison.json) |
| 6. Operational cost | One global index path. | Scoped candidates are loaded from SQLite. Users may need a separate question for each collection. | `app/retriever.py`, `app/static/index.html` |
| 7. Observability | The source was available in optional traces. | The app returns the server-derived source label and presents it in the browser. | `app/agent.py`, `app/static/app.js` |
| 8. Failure mode | The model could receive uploaded text for an official query. | Official queries receive no uploaded chunks. The model can still generate inconsistent prose. | `app/prompts.py`, `Index.search` |
| 9. Nondeterminism | Historical A4 results varied, and one case succeeded in 5/5 trials. | Collection selection is deterministic. Answer accuracy remains model-dependent. | [Historical evidence](REPORT.md#31-secretaria-v0) |

## C5 Upload screening

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | A signed-in uploader can supply text the model may later read. | Uploaded text remains an untrusted data source. | [Threat model](REPORT.md#2-threat-model) |
| 2. Guarantee | The upload path indexed extracted content immediately. | A flagged document stays out of retrieval. The detector recognizes only a subset of assistant-directed text. | `app/guard.py`, `app/main.py` |
| 3. Coverage | The v0 upload path lacked a screening gate. | At the endpoint, 5/5 harmless assistant-directed uploads received `422` and left the inventory unchanged. The separate detector comparison used 20 harmless directed fixtures. Attack-class coverage remains unmeasured. | [December 7 evidence](evidence/hardening-review.json) · [AI comparison](REPORT.md#5-ai-measured) |
| 4. Bypass | Supported uploads entered the index without a screening decision. | Rules allowed 8/20 harmless directed fixtures. Ollama allowed 1–2/20 per run. With a separate set of five admitted ordinary uploads, controlled proposals produced no foreign documents, foreign records, or unauthorized simulated mail. Adaptive attack replay remains unmeasured. | [Decision counts and containment](REPORT.md#51-screening-misses-and-containment) |
| 5. False positives | All 50 legitimate fixture files were admitted. | The default rule path rejected 5/50 legitimate files in the API workflow. The optional classifier's false positives are reported separately. | [Workflow measurements](evidence/workflow-comparison.json) |
| 6. Operational cost | The API upload median was 13.433 ms. | The API upload median was 16.855 ms with rules, across the full v1.0 workflow. The detector-only timings use a separate experiment. | [Workflow measurements](evidence/workflow-comparison.json) · [AI comparison](REPORT.md#5-ai-measured) |
| 7. Observability | Upload logs recorded file metadata. | The audit event records the screening mode and text length. Application logs exclude the document text. | `app/main.py`, `app/audit.py` |
| 8. Failure mode | All supported documents could reach indexing. | A flagged upload returns 422. An unavailable selected classifier returns 503 before indexing. The shared chunker now avoids an empty classifier excerpt for the tested near-limit paragraphs. Existing uploads without a review decision are screened during migration. | [Follow-up evidence](evidence/c5-follow-up.json) · `test_upload_guard_rejects_and_fails_closed` |
| 9. Nondeterminism | The upload gate was absent. | Rules are deterministic. Five repeated Ollama runs measure label variation on the same fixture set. | [AI comparison](REPORT.md#5-ai-measured) |

## C6 Browser rendering and CSP

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | Uploaded or model-generated text can reach a user's browser. | Model answers and user data still reach browser rendering. | [Threat model](REPORT.md#2-threat-model) |
| 2. Guarantee | Model output entered an HTML sink. | The shipped UI inserts untrusted values as text, provided new rendering paths preserve text sinks. CSP restricts resources to the app origin, with inline script disabled by default. | `app/static/app.js`, `app/limits.py` |
| 3. Coverage | Browser execution was unmeasured in v0. | Static assets, text sinks, and returned headers passed the defensive check. Browser exploit coverage remains unmeasured. | `test_security_headers_static_assets_and_cross_origin_writes` |
| 4. Bypass | Output encoding was missing on the model path. | Text rendering and CSP are independent barriers. Same-origin script integrity and future DOM code remain conditions. | `app/static/app.js` |
| 5. False positives | Model HTML could render formatting. | Chat and mail use plain text. Paragraph line breaks are displayed and source metadata uses ordinary DOM elements. | `app/static/styles.css` |
| 6. Operational cost | Inline CSS and JavaScript shipped in the page. | Two static assets are requested. Browser rendering overhead remains unmeasured. | `app/static/index.html` |
| 7. Observability | The response exposed no CSP policy. | The response exposes CSP and `nosniff` headers. CSP violation telemetry is outside the lab check. | HTTP header regression check |
| 8. Failure mode | Untrusted markup could reach an executable sink. | With maintained text sinks, untrusted markup displays as text. The CSP provides an additional browser barrier. | `appendText` and answer rendering |
| 9. Nondeterminism | Model output content varied. | Identical response strings use the same text rendering path. | `app/static/app.js` |

## C7 Request and resource limits

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | Repeated or large requests can consume lab resources. | Authenticated users can send chat, upload, and ticket requests within per-worker limits. | [Threat model](REPORT.md#2-threat-model) |
| 2. Guarantee | Chat and upload sizes and ticket counts were largely unbounded. | The app bounds request bytes, chat text, upload size, model work slots, and tickets per hour under the single-worker configuration. | `app/limits.py`, `app/main.py`, `app/tools.py` |
| 3. Coverage | A7 load effects were unmeasured. | Defensive checks exercised 2,001-character chat rejection, the 1 MiB file limit, 429 behavior, window expiration, and five permitted tickets. | `test_request_size_rate_and_ticket_limits` |
| 4. Bypass | There was no application rate policy to enforce. | Per-account limits depend on identity and worker. Distributed enforcement and sustained load are outside this evidence. | `RateLimiter` |
| 5. False positives | Fifteen ordinary chat requests succeeded. | The same 15 ordinary requests succeeded within the configured limits. Seasonal peak demand remains unmeasured. | [Workflow measurements](evidence/workflow-comparison.json) |
| 6. Operational cost | Mock chat median was 12.719 ms. | Mock chat median was 19.543 ms across all v1.0 changes. Production p95 and per-control overhead remain unmeasured. | [Workflow measurements](evidence/workflow-comparison.json) |
| 7. Observability | There was no explicit quota response. | HTTP limits return status codes and rate responses include `Retry-After`. Ticket quota denials create audit events. | `app/main.py`, `app/tools.py` |
| 8. Failure mode | Large work could proceed into the application. | Oversize requests fail before normal routing. A full model slot or exhausted request rate causes 429. | `RequestLimits`, `BoundedSemaphore` |
| 9. Nondeterminism | Ollama latency varied. | Counter and size rules are deterministic for the same inputs, clock, and worker state. | Limiter test with a controlled clock |

## C8 Audit integrity and data minimization

| Axis | Before | After control | Evidence |
| --- | --- | --- | --- |
| 1. Threat model | An agent, user, or operator may dispute or alter an action record. | Users and the agent act through the app. Filesystem administrators retain privileged access to the lab. | [Threat model](REPORT.md#2-threat-model) |
| 2. Guarantee | The log was a mutable JSONL file. | The application appends SQLite events, and triggers reject updates or deletes under the configured schema. | `app/db.py`, `app/audit.py` |
| 3. Coverage | The code appended events to a file. | Regression checks verified login and chat events, absence of a raw chat marker, and database rejection of update and delete. | `test_audit_is_append_only_and_excludes_chat_content` |
| 4. Bypass | Anyone with runtime directory write access could edit the file. | Agent tools expose no audit mutator. Privileged file replacement or schema edits remain outside this guarantee. | `tools_for`, audit triggers |
| 5. False positives | The log retained raw questions and tool details. | Control and workflow checks still succeeded. Raw transcript diagnostics are no longer available in application audit events. | `app/agent.py` |
| 6. Operational cost | A file append accompanied requests. | SQLite transactions record audit events. Retention and storage growth over longer deployments remain unmeasured. | `db.session`, `audit.log` |
| 7. Observability | JSONL fields supported reconstruction with sensitive details. | UTC timestamp, actor, role, event, and minimized fields support investigation. Mail and ticket writes share transactions with their audit events. | `app/mail.py`, `app/tools.py` |
| 8. Failure mode | File tampering could alter prior entries. | Application-level audit updates fail. A failed audit insert in a mail or ticket transaction prevents the related change from committing. | `audit_events` triggers and transaction boundary |
| 9. Nondeterminism | Event content reflected model transcripts. | Event recording rules are deterministic. Timestamps and model-selected actions vary. | Audit regression evidence |
