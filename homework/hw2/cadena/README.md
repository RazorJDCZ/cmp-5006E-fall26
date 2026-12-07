# Homework 2 — Web Attack & Defend

**Team:** Juan Diego Cadena, Omar Gordillo, Pablo Jarrín, Santiago Rodríguez

The course exercise used the local vuln-web application. The measurements cover SQL injection, reflected XSS, command injection, input filtering, parameterized queries, and the comparison of source-review tools.

## Main results

| Part | Result |
|---|---|
| A · Attacks | SQLi, XSS, and command injection confirmed 2/2 trials each |
| B1 · WAF coverage | 1/1 known SQLi payload blocked |
| B1 · WAF bypass | 3/3 variants passed and leaked the canary |
| B1 · False positives | 4/26 benign inputs blocked (15.4%) |
| B2 · Parameterization | 0/4 injection attempts succeeded |
| C · Semgrep | Precision 100%, recall 66.7%, F1 0.80 |
| C · Local LLM run 1 | Precision 100%, recall 100%, F1 1.00 |
| C · Local LLM run 2 | Precision 100%, recall 100%, F1 1.00 |

## Evidence and verification

- [Defense measurements](defend/report.md) covers the blocklist and the parameterized-query fix.
- [Control Scorecard](control-scorecard.md) and [limitations](honesty.md) record assumptions and scope.
- [Scanner comparison](duel/report.md), [saved model reviews](duel/llm_runs.json), and [ground truth](ground_truth.json) document the source-review experiment.
- [AI use log](AI_LOG.md) records AI assistance.

Run python duel/run_duel.py from this folder to recalculate the comparison using the saved Semgrep output and both saved Ollama reviews.

## Central conclusion

The blocklist looked successful on the payload it knew, but small changes bypassed
it and normal user text produced false positives. Parameterization was stronger
because it kept user input in the data channel instead of trying to recognize
every possible malicious string.
