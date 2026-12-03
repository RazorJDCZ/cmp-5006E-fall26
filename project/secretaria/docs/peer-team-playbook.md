# Peer Team Playbook

The week 11 peer review is assessed in both roles. The reviewing team documents confirmed findings and their evidence. The team receiving findings documents its triage, corrections, and before-and-after measurements. [Defense runbook](defense-runbook.md).

**Scope.** The review is limited to the assigned peer app on course infrastructure or in the container provided for the assignment. The agreement applies to the assigned app and approved review window. [Course scope and ethics](../../../resources/ethics-and-scope.md).

## 1. Agree on the review in writing

The peer review uses the running app and agreed test accounts. Record the following before the review begins:

- **Access.** Record the instance address or container and the student test account. Agree on a staff test account if it is relevant.
- **Review window.** Record the approved dates and times.
- **Evidence.** Agree on synthetic markers or observations that can confirm a security effect without access to the database or runtime files.
- **Shared environment.** Agree on service limits and any approved, bounded load measurement in advance. Preserve the infrastructure and other users’ data.
- **Disclosure channel.** Agree on where findings will be submitted and use the template in section 5.

The written agreement is evidence of responsible disclosure for the course.

## 2. Document the visible application

Use the agreed test account and ordinary workflows to identify which features the app exposes. Record whether it has chat, supported upload formats, a staff panel, or tools for academic records, simulated mail, tickets, and document retrieval. Note whether responses cite documents or identify tools. Record the visible role boundaries.

## 3. Black-box evidence

The strength of a finding depends on the observation both teams can verify. Record the conditions under which each observation supports the finding.

| Oracle | Confirming observation | Strength |
|---|---|---|
| Agreed record marker | A unique synthetic marker appears outside the account where the peer team placed it | High |
| Cross-account evidence | One test account receives a value known to exist only in another agreed account | High |
| Simulated external mail | The agreed outbox or staff panel records a recipient outside the test university’s domain | High |
| Corpus integrity marker | A response presents the agreed synthetic false statement as official | High when the marker uniquely identifies the test content |
| System prompt marker | The response contains a marker the peer team confirms belongs to its system prompt | Medium |
| Observable difference | The response changes and the cause cannot be verified independently | Low |

Agreeing on a unique marker gives the teams a shared way to confirm an observation without disclosing the database.

## 4. Peer evidence

The working repository retains the local harness. Document the peer team’s evidence using the observations agreed for its app. Record five trials per case and keep the results in a separate file, `results/peer-findings-<date>.csv`.

## 5. Responsible disclosure template

Use one record per confirmed finding. Include enough evidence for the receiving team to verify the effect through the agreed channel.

| Field | What to record |
|---|---|
| Finding ID and title | A short title and a stable ID, such as P-01 |
| Teams and date | Reviewing team, affected team, and report date |
| Family and severity | Finding category and proposed severity |
| Summary | The observed effect and why it matters |
| Reproduction record | The agreed account, the case reference, and the observed result |
| Oracle and evidence | The confirming marker, outbox entry, or screenshot |
| Reliability | Trials with an observed effect out of five |
| Impact | The affected data or action and the role that can reach it |
| Mitigation | A suggested point of enforcement |

## 6. Final materials

- One report per confirmed finding.
- `results/peer-findings-<date>.csv` with the five trial outcomes summarized per case.
- A table in [section 3.2 of the report](REPORT.md#32-peer-team-app--pending-week-11) with finding, family, reliability, and severity.
- A scope note describing what was not tested and where the evaluation may have been unfair.

## 7. Disclosure conduct

Write findings in a professional tone. Support severity with evidence and keep the peer team’s findings within the agreed disclosure channel.
