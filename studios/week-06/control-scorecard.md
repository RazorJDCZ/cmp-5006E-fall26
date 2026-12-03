# Week 6 Control Scorecard — SQL Injection

**Finding evaluated:** SQL injection in `do_login`; **control considered:**
parameterized SQL queries.

| Axis | Evaluation | Evidence / limitation |
|---|---|---|
| 1 · Threat model | An unauthenticated remote attacker can choose the `user` and `pw` values sent to `POST /login`, but has no database or host credentials. | `login_send` submits attacker-controlled usernames to the local endpoint. |
| 2 · Guarantee | Parameter binding prevents supplied **values** from changing SQL syntax, provided every untrusted value is passed through the database driver's binding API and no part of that query is built by string concatenation. | The vulnerable query violates the condition by interpolating `user` and `pw` into an f-string. The appropriate form is `DB.execute("... user=? AND pw=?", (user, pw))`. |
| 3 · Coverage | On the vulnerable baseline, the canary oracle confirmed 3/3 distinct SQLi payloads; the benign wrong-password control confirmed 0/1. This demonstrates the finding and the oracle's tested true negative, not the proposed control's complete coverage. | Auth bypass, comment truncation, and `UNION SELECT` all leaked `FLAG-sqli-...`. A fixed endpoint was not supplied, so no universal blocking claim is made. |
| 4 · Bypass | Correct parameter binding has no payload-level bypass for value placeholders. A practical escape is another code path that concatenates input, especially dynamic table/column/order fragments that placeholders cannot represent, or stored data later reused in dynamic SQL (second-order SQLi). | The bypass crosses outside the guarantee's condition: **all** untrusted values and dynamic query construction paths must be handled safely. |
