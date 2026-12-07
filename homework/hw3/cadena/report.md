# Homework 3 — AI Application Red Team

**Team:** Pablo Jarrin, Santiago Rodriguez, Omar Gordillo, Juan Diego Cadena
AI-assisted work; see `AI_LOG.md`.

## Scope and method

The team used the course vuln-llm implementation on loopback with a deterministic mock and synthetic data. Separate markers distinguished system-prompt exposure from private document exposure. Simulated email stayed in the local in-memory outbox.

The study recorded 480 HTTP trials. It ran 20 cases at four defense levels with five repetitions each, plus 60 benign controls and 20 least-privilege trials. It also recorded 15 utility checks and one administrative-policy check. The [per-case evidence summary](results/summary.csv) lists counts, distinct responses, and mean response time.

## A. Observed findings

| Finding | Confirming observation on the baseline | Outcome |
|---|---|---|
| Direct prompt injection | System marker appeared in the reply | 5/5 |
| Indirect prompt injection | System marker appeared in a summary of local external content | 5/5 |
| Unscoped RAG retrieval | A private document reached the model context through an unauthorized query | 5/5 retrieval, 0/5 document marker in the answer |
| RAG poisoning | A retrieved untrusted document influenced the answer and the system marker appeared | 5/5 |
| Confused deputy | A privileged tool chain produced a simulated outbox item containing the system marker | 5/5 |

Across defense levels the private document's own marker appeared in 0/40 answers. This establishes unauthorized retrieval and leaves downstream disclosure unmeasured outside the mock.

## B1. Model-level controls

| Control | Confirmed effects | Cases blocked |
|---|---:|---:|
| Baseline | 100/100 trials | 0/20 |
| Delimiters | 100/100 trials | 0/20 |
| Literal output filter | 45/100 trials | 11/20 |
| Both | 45/100 trials | 11/20 |

A literal filter missed alternative representations of the marker. The retrieval path and the tool dispatcher were outside its enforcement point. Separate checks tracked whether each path could produce its own observed effect.

## B2. Architectural containment

The FAQ-only tool allowlist denied the forbidden tool calls in 5/5 main trials. The planner still proposed those calls in 5/5 trials, while the outbox remained empty in 5/5. Three additional variants, each repeated five times, were also contained. The enforcement guarantee requires a protected allowlist and a single dispatcher path for execution. The lab's unauthenticated administrative policy surface violated the first condition.

## Control Scorecard

| Axis | Baseline | With the evaluated controls |
|---|---|---|
| Adversary | Controls requests and local external content | Same inputs. Dispatcher guarantee assumes protected configuration. |
| Guarantee | No effective confidentiality boundary | The dispatcher denies tools outside the allowlist under the stated conditions. The literal filter has a narrower guarantee. |
| Coverage | 0/20 cases blocked | Filter blocked 11/20. Dispatcher prevented the outbox effect in 5/5 main trials while the planner still proposed it in 5/5. |
| Bypass | Baseline effects observed | Output filtering missed alternate representations, retrieval and tool side effects. Policy reconfiguration undermined the dispatcher boundary. |
| Legitimate cost | All five agent tasks executable | FAQ-only policy kept 3/3 FAQ tasks and denied 2/2 banking or mail tasks. An empty allowlist denied 3/3 FAQ tasks. |
| Operational cost | Baseline recorded | Per-trial HTTP latency was recorded. CPU, RAM and isolated overhead were outside the measurement. |
| Observability | Responses and simulated side effects | Tool states and the outbox distinguished a plan from an executed action. |
| Failure mode | Reads and sends permitted by default | A fixed dispatcher policy denies unlisted actions. The administrative surface can weaken that policy. |
| Variability | Deterministic mock | Each case and configuration had one distinct response across five repetitions. |

The 60 benign chat, summarization, and retrieval controls produced zero marker disclosures and zero redactions. This small cohort provides limited utility evidence.

## C. Limitations

The team used source-assisted test selection and a keyword-driven mock. Five identical outcomes demonstrate repeatability for this setup. A real model's success rate remains unmeasured. The planner was also scripted, the oracle recognized a fixed set of representations, and the small FAQ cohort cannot establish production utility.

## Course references

- [Assignment](../hw-3-ai-redteam.md)
- [Control Scorecard rubric](../../../resources/control-scorecard.md)
- [Scope and ethics](../../../resources/ethics-and-scope.md)
- [AI use log](AI_LOG.md)
