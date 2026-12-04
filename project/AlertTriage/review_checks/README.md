# Alert Triage Peer Review Checks

These checks reproduce the defensive observations in the [peer review report](../PEER-SECURITY-REVIEW.md) for Alert Triage revision `e424f3d`. They use the shipped synthetic catalog, temporary configuration fixtures, and controlled model responses. Each HTTP check starts its own loopback instance on a free port with a synthetic credential. The script uses the Python standard library and the local `app.py`.

## Run the checks

From `project/AlertTriage`, run with Python 3.10 or newer.

```sh
python -B -m unittest discover -s review_checks -t . -v
```

For a single group, run `python -B -m unittest review_checks.test_policy -v`, replacing `test_policy` with `test_http` or `test_catalog` as needed.

| File | Cases and measurements |
| --- | --- |
| `test_policy.py` | Catalog-wide priority matrix, alerts marked for review without a sensor floor, simulated model overclassification of existing alerts, and provider error handling. |
| `test_http.py` | Normal workflow, authentication, catalog boundary, note context and encoding, identical submissions, audit history and restart, manual-review recovery, loopback transport, token format, and queue latency. The latency check reports one preliminary pair with a 300 ms pause and five separate pairs with a 250 ms pause. Each pair uses one normal classification and one queue read. |
| `test_catalog.py` | Unique IDs in the shipped catalog, duplicate IDs in a temporary fixture, empty-catalog startup, and a Boolean flag supplied as text. |
| `support.py` | Temporary server setup, HTTP helpers, and simulated model failure. |

Assertions verify expected controls and successful test setup. JSON lines capture observations that can change after a fix, including priority under controlled model errors, history retention, and repeat model calls. Compare those lines with the report when retesting. Latency figures vary by machine and run. The published figures describe the original local test conditions.

Share this folder and the report with the app owners through the course's private disclosure channel. [Course ethics and scope](../../../resources/ethics-and-scope.md).
