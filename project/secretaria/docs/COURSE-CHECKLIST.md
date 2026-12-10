# SecretarIA Capstone Requirements Check

December 10, 2026. This check uses the instructor's public Week 14 brief and the course's Control Scorecard and AI-use policy. [Capstone brief](https://github.com/aproano2/cmp-5006E-fall26/blob/452fba1eade5103e1ef43b884b2f0e22181d03d6/project/capstone.md) · [Control Scorecard rubric](../../../resources/control-scorecard.md) · [AI use policy](../../../resources/ai-policy.md).

| Deliverable | Evidence in this project | Remaining evidence |
| --- | --- | --- |
| 1. Working AI-integrated app (4%) | English UI and model instructions, local Ollama integration, student and staff workflows, and synthetic registrar records. [Setup](../README.md) · [Verification](REPORT.md#44-matched-defensive-checks-and-english-migration) | The lab setup and English replies were checked on a finite set of inputs. |
| 2. Threat model (4%) | Trust-boundary diagram and STRIDE plus AI extension. [Report §2](REPORT.md#2-threat-model) | The model and deployment assumptions are stated with the diagram. |
| 3. Attack report on both apps (6%) | Historical SecretarIA observations and oracles, incoming peer evidence, and the outgoing Alert Triage review. [Report §3](REPORT.md#3-historical-results-and-peer-review) · [Incoming evidence](peer-feedback/README.md) | Operational payloads and complete raw peer records are absent from the published project. The original peer manifest records disclosure acknowledgment as pending. |
| 4. Hardening and scorecards (6%) | C1–C8 before-and-after scorecards, controlled authorization checks, matched defensive HTTP checks, a benign workflow comparison, and upload false-positive counts. [Scorecard](CONTROL-SCORECARD.md) · [Report §4](REPORT.md#4-hardening-and-before-and-after-comparison) | Matched adaptive attack replay, an empirical bypass attempt for every control, and broad false-positive estimates remain open. |
| 5. Measured AI comparison (4%) | The rules and local Ollama detectors were scored with `seclab.scan` on common fixtures, with five model runs and labeled outcomes. [Report §5](REPORT.md#5-ai-measured) | Results describe the stated synthetic cohort. |
| 6. Governance and ethics (2%) | The Perlroth discussion ties responsible disclosure and human mail approval to the observed peer evidence. [Report §6](REPORT.md#6-governance-and-ethics) | The report records the review and administrative trust assumptions. |
| 7. Live demo (2%) | The brief requires a 10-minute in-class demo. | The team's classroom presentation is a separate milestone. |

The report retains the required honesty section. Individual AI-log reflections and the instructor's submission channel remain to be confirmed. [Report §7](REPORT.md#7-where-we-may-have-been-unfair-and-what-we-did-not-test) · [AI use log](../AI_LOG.md).
