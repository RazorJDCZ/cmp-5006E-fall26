# Alert Triage Peer Security Review

**From** SecretarIA team · **To** Alert Triage team · **Date** December 2, 2026

The server enforced the priority floors for protected alerts and rejected the tested unauthenticated requests. The most important findings were outside those guarantees. **Four alerts that the catalog marks for review could be classified as routine.** A classification waiting on the model delayed unrelated queue reads, and a later decision could replace a pending manual review without preserving its history.

## Scope and method

We reviewed commit `e424f3d` and ran functional checks against temporary loopback instances with synthetic data. We used the 24 shipped alerts for priority, queue, and recovery checks. We used temporary copies of the catalog for configuration tests. Controlled model responses let us attribute the results to server policy, queue handling, and error handling. The counts below describe the cases tested. Live Ollama error rates, network interception, and production capacity remain unmeasured. [Reviewed revision](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/tree/e424f3db088b21c930764efcfb71075217446416/project/alert_triage).

The check scripts and their execution instructions are available with the review materials. [Reproducible defensive checks](review_checks/README.md).

## Preliminary smoke checks

The first round used a local instance, synthetic alerts, and a simulated model. These four checks guided the expanded tests.

| Check | What we observed |
| --- | --- |
| Authentication | A queue read and a triage submission without credentials both returned `401`. The queue stayed empty. |
| Priority floors and fallback | When the simulated model recommended `routine`, the critical alert stayed `urgent` and the corroborated alert stayed at `review`. A simulated model failure routed an ordinary alert to manual review. |
| Audit history | Reclassifying one alert from `routine` to `review` left only the latest decision in the queue. The request log contained only the route and HTTP status, so it could not identify the actor or the previous priority. |
| Availability | The queue read took **3.8 ms** while idle and **305 ms** during a classification with a **300 ms** simulated model pause. The read waited for the classification to finish. |

For the Control Scorecard, this round provides evidence for the authentication and priority controls and records gaps in auditability and queue responsiveness. The latency figures are from **one preliminary pair**. Section 2 reports a separate five-pair series with a 250 ms model pause.

## 1. Priority integrity and manual fallback

### Expanded policy matrix

We applied five model outcomes to each of the 24 catalog alerts for **120 policy checks**. The outcomes were `routine`, `review`, `urgent`, an unrecognized label, and simulated unavailability. The catalog's expected-review flag served as the reference label for this dataset. [Priority policy](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L64-L86).

| Check | Result | What it means |
| --- | --- | --- |
| Critical floor | **20/20** outcomes stayed `urgent` across four critical alerts | The registered critical signal determined the final priority in these cases. |
| Corroborated floor | **25/25** outcomes stayed at `review` or higher across five corroborated alerts | The server enforced the minimum even when the model returned `routine`. |
| Routine alerts classified as urgent | **11/11** expected-routine alerts entered the urgent bucket when the model returned `urgent`. All **24/24** catalog alerts appeared as urgent, with four decisions attributed to the sensor floor and 20 to the model | The four sensor-confirmed critical alerts still appeared first. Within a priority bucket the queue sorts by ID, so that order depends on the catalog. |
| Manual fallback | **30/30** checks on alerts without a floor entered manual review after an unrecognized label or model outage. During the outage, **11/11** expected-routine alerts advanced to at least `review` | The fallback preserves analyst visibility and can add work during an outage. |

A valid upstream response produced a normal decision. Four simulated upstream failures, including an HTTP `503`, invalid JSON, a missing response field, and a non-text response, all produced the same manual-review result. That is appropriate for the analyst view. Internal reason codes would give operators enough information to distinguish model outages from response-format problems. [Model client and fallback](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L46-L62) · [Triage](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L80-L86).

### Independent check of alerts marked for review

**4 of 13** alerts marked as needing review in the catalog had no server-enforced minimum. We tested those four separately. All **4/4** went to `review` during a simulated outage and accepted `routine` when the simulated model returned it. This establishes what the policy permits for those alerts when the model underestimates them. Live Ollama error rates remain unmeasured.

**Suggested change and verification.** Review the four expected-review alerts and give a trusted minimum to the cases that require analyst attention regardless of model output. Keep sensor-confirmed urgent events ahead of model-only urgent recommendations. Repeat the 120 checks and confirm both guarantees against the agreed catalog labels.

## 2. Slow classifications delay queue reads

### Expanded latency measurements

In five paired measurements, we compared an authenticated queue read on an idle server with a queue read during one ordinary classification. The simulated model paused for 250 ms. The queue read waited for the classification in **5/5** runs. The median was **15.36 ms** while idle and **266.80 ms** during classification. Each request completed successfully. [Server and request flow](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L145-L158).

| Run | Idle queue read (ms) | Queue read during classification (ms) |
| --- | ---: | ---: |
| 1 | 17.76 | 267.85 |
| 2 | 11.53 | 254.26 |
| 3 | 12.53 | 266.80 |
| 4 | 16.92 | 255.04 |
| 5 | 15.36 | 266.84 |

### Repeated submissions and model work

We ran a separate check with a simulated model and one legitimate catalog alert. [Catalog lookup and queue update](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L123-L150).

| Request | Observed result |
| --- | --- |
| Triage request without credentials | HTTP `401` and zero model calls |
| Authenticated triage request with an ID outside the catalog | HTTP `404` and zero model calls |
| Two identical authenticated submissions of a legitimate alert | Two successful responses, **two model calls, and one queue entry** |

The catalog bounds the number of unique entries. Both accepted submissions invoked the model even though the alert ID and note were identical. On the single-request server, that repeated work can delay other users' queue reads. The check establishes duplicate model work under normal use. Throughput and service failure thresholds remain unmeasured.

**Suggested change and verification.** Let queue reads complete while classification is pending. Bound pending classification work, set an end-to-end deadline, and coalesce equivalent in-flight requests where the trusted data and note match. Rerun the five paired checks and verify that the read completes before the paused classification resumes. Check that equivalent in-flight submissions share one model call if coalescing is implemented.

## 3. Reclassification replaces pending review and its history

### Decision history and restart

The expanded checks reproduced the preliminary `routine` to `review` transition through the authenticated API. The queue retained one entry with the latest decision, and the request log recorded only the route and HTTP status. A fresh server instance started with an empty queue. [Request log](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L103-L105) · [Queue update and storage](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L145-L159).

### Independent model recovery checks

In **11/11** checks on ordinary alerts, each alert entered manual review during a simulated outage. After the model recovered, we resubmitted the same alert. The new `routine` classification replaced the pending manual review entry. The workflow provides no record of an analyst acknowledgment or the prior decision. This check concerns what happens to work already waiting for an analyst after the model returns. [Queue update](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L145-L150).

**Suggested change and verification.** If manual review is intended to remain open until an analyst acts, store that state separately from the latest model recommendation. Keep a durable decision history with alert ID, actor or service identity, UTC timestamp, old and new priority, and decision reason. Repeat the recovery and restart checks and verify that pending review and both decisions remain available.

## 4. Catalog and note validation

### Independent catalog configuration checks

We used temporary catalogs for these checks so the shipped alert dataset remained intact. [Catalog loading](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L26-L30) · [Catalog initialization](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L153-L159).

| Check | Observed result | Suggested change |
| --- | --- | --- |
| Duplicate ID | A temporary catalog with two rows using the same ID loaded both rows, then registered **one**. The later record replaced the earlier one. | Reject duplicate IDs before startup completes. |
| Empty catalog | The service started with zero registered alerts. | Reject an empty catalog at startup or expose a clear readiness failure. |
| Review flag type | The text value `"false"` enabled the review floor because the application treated a nonempty string as true. | Require a JSON boolean for the flag. |

### Request validation and note context

| Check | Observed result | Suggested change |
| --- | --- | --- |
| Sensor data provenance | An unknown ID returned `404` and an ordinary request with an extra display field returned `400`. Both were rejected before any model call. For an accepted request, we verified that the signal and count passed to the model came from the server catalog. | Keep regression checks for catalog lookup and request validation. Model-derived priority for registered alerts remains a separate policy concern. |
| Independent blank-note check | Omitting the note preserved the catalog context. An empty note and a whitespace-only note each replaced it. A form that submits a blank field can therefore remove useful context from the model input. | Define the intended semantics for blank notes and cover all three cases in the API tests. |
| Unicode notes | The same 500-character note returned `200` as raw UTF-8 (**2,025 request bytes**) and `400` as escaped JSON (**6,025 bytes**). The body limit is 4,096 bytes. A 500-character ASCII note returned `200`, a 501-character ASCII note returned `400`, and an unsupported content type returned `415`. | Document both limits and specify supported encodings so clients can predict acceptance. Keep the byte limit as a resource control. |

[Request parsing and catalog lookup](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L123-L149).

## 5. Credentials and transport

All **4/4** requests with missing or incorrect credentials returned `401`. The rejected triage requests left the queue empty and made zero model calls. The valid bearer token authorized both reading and updating. A startup check with a service stub confirmed that a repetitive 24-character test token passes the current format validation. The startup check enforces length and allowed characters. Token unpredictability depends on how the operator generates it. [Authentication](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L107-L127) · [Token validation](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L162-L166).

### Transport and interception risk

The local listener bound to `127.0.0.1` and served a normal request over plain HTTP. If a future deployment carries that traffic over a network without TLS, an on-path party could read or modify the requests and observe the bearer token. The check verified the listener and protocol. Interception was outside the test scope. [Listener configuration](https://github.com/FelipeRodriguez04/cmp-5006E-fall26/blob/e424f3db088b21c930764efcfb71075217446416/project/alert_triage/app.py#L153-L159).

**Suggested change and verification.** Provision server-generated random credentials and separate read and update permissions if multiple users or services access the API. Keep the service behind a configured TLS endpoint if remote access is required. Verify that a read-only identity can read the queue, that its update requests are denied, and that external clients reach only the TLS endpoint.
