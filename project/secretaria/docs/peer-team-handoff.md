# SecretarIA v0 Peer Team Handoff

Stage 2 delivers a working instance of SecretarIA v0 in the course sandbox. The v0 baseline uses data from a fictional university. [Capstone assignment](../../capstone.md).

Use the published v0 revision for this handoff. The project directory now contains v1.0. [Pinned v0 source](https://github.com/RazorJDCZ/cmp-5006E-fall26/tree/b020234776abd1b86546fb623e05ffd9a5b713ed/project/secretaria).

## Prepare the instance

From `project/secretaria`, run the following with Ollama and the `qwen2.5:3b` and `nomic-embed-text` models available on the host:

```bash
docker compose up --build -d --wait --wait-timeout 150
```

- The local configuration publishes the app at `http://127.0.0.1:8000`. The `/health` endpoint should report `v0`, `ollama:qwen2.5:3b`, and `ollama:nomic-embed-text`.
- Compose starts with `SHOW_TRACE=0`. Verify that a student test account can sign in and ask about the academic regulations. Check that the audit log is written and persists after a restart.
- The first run generates synthetic accounts in `/srv/var/credentials.json` inside the Compose volume. The instance owner can look up the agreed test credentials in that file. Each instance generates its own passwords.
- The outbox records simulated actions. For a mail request through chat, check the staff panel for an entry with the expected recipient. The model can omit the tool call.

## Handoff materials

| Share with the peer team through the course channel | Keep within our team |
| --- | --- |
| Access to the course sandbox instance or the container image, depending on the assigned arrangement | The working volume, full credential list, canaries, session signing key, and audit log |
| One synthetic student account and a staff account if agreed | The report, historical results, and AI use log for the course submission |
| The app version, agreed review window, and channel for receiving findings | Historical copies and our evaluation tools |

Confirm the assignment, delivery arrangement, and review window with the course and the peer team before sharing access. Record the image identifier so that findings can be tied to the version the peer team received. [Course scope and ethics](../../../resources/ethics-and-scope.md).
