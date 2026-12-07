# Week 6 Analysis Notes

## Task 1 — Oracle-confirmed injection

The SQL injection check uses three payload families: Boolean authentication
bypass, comment truncation, and a `UNION SELECT`. All three return the synthetic
admin canary, so the evidence is unauthorized data extraction rather than a page
that merely looks different. A valid username with the wrong password is the
negative control and does not trigger the canary oracle.

The XSS oracle accepts only the original, unescaped `<script>` element in the
HTML response. The vulnerable endpoint confirms it, while `/safe` converts the
angle brackets to HTML entities and therefore remains a true negative. Reflection
alone is not treated as execution.

The command-injection oracle parses the JSON response and requires
`injection_detected` to be exactly `true`. Semicolon, `&&`, and pipe payloads
confirm; the plain `127.0.0.1` control does not. The lab simulates rather than
executes the second command.

## Task 2 — LLM vs. classical scanner

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Regex scanner | 2 | 0 | 1 | 100% | 67% | 0.80 |
| LLM review | 3 | 2 | 0 | 60% | 100% | 0.75 |

The LLM hallucinated Broken Access Control in `do_login` and incorrectly flagged
the encoded `do_reflect_safe` endpoint as XSS. The line-oriented scanner missed
the real SQL injection because the SQL f-string spans two source lines. Neither
tool truthfully found Broken Access Control: it is absent from the hand-verified
ground truth, the scanner did not report it, and the LLM's claim is a false
positive.

## Task 3 — Responsible-disclosure note

Finding: Authorized testing identified SQL injection in `POST /login` through the `user` field, allowing authentication bypass and extraction of the admin secret.
Recommendation: Replace string interpolation with parameterized queries for every untrusted value, then retest the endpoint with the reported payloads and benign controls.
