# AI Use Log for the Alert Triage Peer Review

## Reproducible defensive checks

**Tool** OpenAI Codex.

**What we asked for** Package the checks used in the SecretarIA team's review of Alert Triage so the app owners can repeat them.

**What the assistant produced** Standard-library Python checks and instructions covering the local API, alert priority policy, temporary catalog fixtures, simulated model failures, repeat submissions, and queue timing. The original observed metrics are recorded in the peer review report.

**What was kept** The checks in `review_checks/`, the documentation, and the existing app source and catalog from revision `e424f3d`.

**What the assistant verified** All 14 automated checks ran successfully on the local copy. Timing samples were generated anew by the runner. The peer review report retains the figures from the original runs.

**Did I understand it?**
