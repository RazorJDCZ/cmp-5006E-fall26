# Homework 2 — SQL injection defenses

The WAF in [controls.py](controls.py) uses a three-rule blocklist. Its coverage and cost were measured on the course target.

| Measurement | Result |
|---|---|
| Known SQL injection case blocked | 1/1 |
| Alternative cases passed the WAF and exposed the synthetic canary | 3/3 |
| Benign inputs blocked | 4/26 (15.4%) |
| Injection cases that succeeded after parameter binding | 0/4 |
| Legitimate login | Passed |

[False-positive data](false_positives.csv) and the [defense summary](defense_summary.json) contain the recorded results. [Parameterized login results](positive_model_results.csv) and [WAF coverage](waf_coverage.csv) identify test cases by stable IDs. [WAF bypass outcomes](waf_bypasses.csv) records the observed effects.

The positive model binds the username and password through the database driver. The conditional guarantee applies when every untrusted value is bound and the application builds no SQL fragments from untrusted input.
