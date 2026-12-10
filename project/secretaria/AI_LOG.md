# SecretarIA AI_LOG — Did I understand it?

## 1. 2026-11-27 — Concept, threat model, v0 code

**Did I understand it?** (Cadena) Yes — the model only *proposes* a tool call as text (a name plus JSON arguments). Nothing happens until `tools.execute()` in `app/tools.py` runs it. In v1.0 the dispatcher rebuilds the allowlist from the session role (`tools_for(user)`), rejects unknown tools or unexpected/oversized arguments, and the handlers derive identity from the session (e.g. a student's record ID comes from `user.student_id`, not from the model). So the dispatcher, not the prompt, is the security boundary: a prompt injection can change what the model asks for, but not what the server agrees to do. In v0 the same tools were accepted for every role, which is why A2/A3 worked.

## 2. 2026-11-30 — v0 verification and Ollama measurement

**Did I understand it?** (Gordillo) Yes — a *case* is one payload; we ran each one 5 times because the model is nondeterministic. "Cases confirmed" counts payloads that worked at least once (e.g. A1: 5/6), which says the vulnerability exists. "Trials with an effect" counts every successful run (A1: 9/30), which estimates how reliably an attacker can trigger it. A family can be fully confirmed but unreliable — 13 of 14 confirming cases had mixed results — so reporting only the case count would overstate the risk, and reporting only the trial rate would hide that the bug is real.

## 3. 2026-11-30 — Report and peer team materials

**Did I understand it?** (Jarrín) Yes — a canary only proves something if (1) it is unique and random, so it cannot appear by chance or be guessed by the model, (2) it is placed only in the protected asset (another student's document, the system prompt), and (3) it is observed somewhere the attacker should not reach (the response, the outbox). If those hold, seeing the marker is a sound oracle for disclosure. It does not prove anything if the marker is absent — the model may have read the data and paraphrased it — which is why P-01 had 0/5 markers but was still a real finding from source review.

## 4. 2026-11-30 — Requirements review and functional verification

**Did I understand it?** (Rodríguez) Yes — functional checks show the legitimate path works: a student gets an official answer, their own record, a ticket. They say nothing about what an attacker can do, because they never try a forbidden action. A security claim needs a test that attempts the forbidden thing (another user's document, an external recipient), a defined oracle for success, and repeated trials. That is also why the functional selection deliberately excluded the five vulnerability cases: passing tests there would not have meant "secure".

## 5. 2026-11-30 — Peer team handoff preparation

**Did I understand it?** (Cadena) Yes — `seed()` in `app/seed.py` opens one SQLite transaction (`BEGIN IMMEDIATE`) and writes users, students, documents and the `meta.seeded = 1` flag inside it. If anything fails (e.g. the embedding call to Ollama), the whole transaction rolls back, so the database is left with no partial users or chunks and no "seeded" flag. On the next start the app sees the flag is missing and seeds again from scratch; if the flag is present it only runs `index.ensure_consistent()` to check the index matches the stored documents. Before this fix, a half-seeded directory could block startup.

## 6. 2026-11-30 — English documentation

**Did I understand it?** (Gordillo) Yes — a translation can silently change what the report claims: a renamed file breaks a link to evidence, and a retyped number (9/30 vs 9/50) changes the result. Checking every link and anchor keeps each claim traceable to its CSV or log, and comparing the counts against the original CSV ensures the English report states the same measurements as the raw data, not the translator's (or the AI's) version of them.

## 7. 2026-12-01 — Team review archive

**Did I understand it?** (Jarrín) Yes — to reproduce the app you need the source, `requirements.txt`, the Docker / Compose files, the synthetic official corpus, the docs, and the functional tests; the seed script regenerates the data deterministically. Runtime credentials (`var/credentials.json`) and the SQLite database are generated state: shipping them would leak the passwords and session secrets of that instance, carry over old uploads and audit data, and make results depend on a specific run instead of a clean start. Excluding them is also how we checked the ZIP is self-sufficient.

## 8. 2026-12-03 — Incoming peer feedback

**Did I understand it?** (Rodríguez) Yes — P-01 is a defect in the code: retrieval in v0 ranked documents with no `owner = current user` filter, so other students' chunks could enter the model context. That is proven by reading the code (and by inspecting the context). Seeing the marker in the *answer* is a separate, end-to-end effect that also depends on the model choosing to repeat it. The peer saw 0/5 markers, so the leak to the user was not observed, but the access-control bug was still real and the fix (C1, filter before ranking) addresses the cause, not the symptom.

## 9. 2026-12-03 — v1.0 and Control Scorecard

**Did I understand it?** (Cadena) Yes — upload screening (C5) is a *negative* model: it tries to recognize bad text (assistant-directed instructions) and can miss rephrasings, so it only raises the attacker's cost. Authorization (C1–C3) is a *positive* rule written in code: only the owner's documents, only allowed tools for the role, the student ID from the session, institutional recipients and staff approval. It holds no matter what text the model reads. Screening has a measured cost: the rules rejected 5/50 benign uploads (10 % false positives); the Ollama classifier caught more (90–95 % vs 60 % recall) but flagged 13/50 (26 %), which is why rules stayed the default.

## 10. 2026-12-07 — Team repository sync

**Did I understand it?** (Gordillo) Yes — the fork contains only what was committed and pushed; the commit hash (`0488150`) identifies exactly that version. Local edits are visible with `git status` (modified/untracked) and `git diff`, and `git diff origin/main` shows what differs from the published branch. Evidence in the report should point to committed files or a commit hash, because the grader can only see the fork, not anyone's working copy.

## 11. 2026-12-07 — Post-hardening review

**Did I understand it?** (Jarrín) Yes — the test double replaces the LLM with one that emits fixed tool proposals (e.g. "read record 0007", "email someone@externo.test"). That simulates the worst case — the model fully obeying an injection — and shows the server blocks it every time (0/5 foreign records, 0 outbox entries). It proves the enforcement point, deterministically. It does not measure how often the real `qwen2.5:3b` would be tricked, or whether some path we did not test still leaks. A matched live rerun of the original A1–A6 / P-01–P-03 payloads with 5 trials each would give a real end-to-end attack success rate to compare with v0's 9/30, 2/30, 4/30, etc.