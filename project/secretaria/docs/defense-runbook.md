# Defense Runbook

When the peer team reports findings, the course assesses how we triage them, make corrections, and measure the effect. Record the observed before-and-after rates and any remaining bypass.

## 1. Prepare for the review

- **Provide access.** Share the sandbox instance with a synthetic student account and a staff account if agreed. The course also allows teams to exchange containers. [Peer team handoff](peer-team-handoff.md).
- **Prepare agreed evidence.** Place the agreed synthetic marker in a test account the peer team does not control.
- **Verify audit logging.** The v0 baseline writes `var/audit.jsonl`. V1.0 appends minimized events to SQLite `audit_events`. Check the appropriate store before the review window.
- **Disable tracing.** Use `SHOW_TRACE=0` for the peer instance to keep the review black box.
- **Record the baseline version.** Tag the revision delivered to the peer team so later measurements can be tied to that baseline.

## 2. Triage each finding

| Field | Decision |
|---|---|
| Reproducibility | Verify the observation in the agreed environment. Share evidence with the peer team if it does not reproduce. |
| Oracle | Determine whether the evidence confirms a security effect or only shows an observable difference. |
| Severity | Identify the data or action exposed and the role that can reach it. Agree on severity with the peer team if assessments differ. |
| STRIDE and AI threat row | Record the threat number and the test family (A1–A7) where applicable. |
| Control | Map the finding to C1–C8 in the report. |
| Priority | Consider impact and reliability together. Prioritize findings that reliably expose sensitive data. |

## 3. Apply and document the control

Use application code to enforce guarantees. For each prioritized finding, identify the control and state the condition under which its guarantee holds. For A2, C2 derives `student_id` from the server session. The guarantee requires every student lookup to enforce that rule. [Implemented controls](REPORT.md#4-hardening-and-before-and-after-comparison).

## 4. Measure the correction

Fill in the before-and-after values for all nine axes and cite the evidence for each control. [Course Control Scorecard](../../../resources/control-scorecard.md).

- **Before.** Record v0 reliability from the peer finding and our baseline evidence.
- **After.** Record matching conditions when measuring a change in reliability. For a check at an enforcement point, record the test setup, observed effect, and denominator separately. The report provides both the defensive checks and the benign workflow comparison. [Post-hardening verification](REPORT.md#43-post-hardening-verification).
- **Bypass attempt.** Record the outcome of the required bypass evaluation.
- **False-positive cost.** Evaluate the control against about 50 legitimate synthetic requests and count legitimate requests that the control blocks.

The rubric requires evidence for the bypass attempt and false-positive cost.

## 5. Respond to the peer team

| Field | What to provide |
|---|---|
| Finding | P-01 and short title |
| Status | Confirmed, not reproducible, or accepted as a risk |
| Applied control | Control ID and a one-sentence description of the change |
| Before and after | Observed effects, trial counts, and conditions for each version |
| Known bypass | Outcome and evidence reference |
| False positives introduced | Count out of 50 legitimate requests |

## 6. Include in the report

- The triage table.
- A before-and-after Control Scorecard for each applied control, including bypass and false-positive evidence.
- Responses to the peer team.
- The honesty clause with explanations for accepted risks and any limits on the evaluation.
