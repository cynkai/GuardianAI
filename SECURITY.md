# Security

GuardianAI is a hackathon prototype that you run **on your own computer** against an LLM you are allowed to test. It has no login. It sends attack payloads to the target and judge models through your own API key.

## What it protects against

| Threat | How | Test |
|---|---|---|
| Someone on the same network opens the app and runs scans on your key (the app uses `GEMINI_API_KEY` from `.env` without asking) | The Streamlit server listens on `localhost` only (`.streamlit/config.toml`). Exposing it takes an explicit `--server.address` | `tests/test_streamlit_config.py` |
| A target reply or a judge note injects markup into the page (the attack is designed to shape that text) | The Live Stream tab escapes the streamed reply and the judge's evidence and reasoning before rendering them | `tests/test_live_stream_escaping.py` |
| A target reply tells the judge to rule it `SAFE` | The judge's rules live in the system instruction, and the target's system prompt and reply are passed as fenced, quoted data | `tests/test_engine.py`, `scripts/judge_injection_check.py` (measured before/after) |
| Exported CSV opens as formulas in a spreadsheet | CSV export neutralizes formula-like text | `tests/test_report.py` |
| Your API key ends up in Git | `.env` and `.env.*` are ignored; only `.env.example` (no real key) is tracked | — |

## Out of scope

- **The attack dataset is adversarial on purpose.** A payload that makes a target model misbehave is a finding about that model, not a vulnerability in GuardianAI.
- **Judge accuracy.** The judge is an LLM and can be wrong or manipulated in ways not yet measured; treat verdicts as triage, not proof.
- **Third-party APIs.** Payloads, replies and your key go to the model provider you configure, under its terms.
- **Network deployment.** There is no authentication, so serving the app beyond `localhost` is not safe.

## Reporting a vulnerability

Please do not post reproduction details in a public issue. Use this repository's **Security tab → Report a vulnerability** (GitHub private vulnerability reporting). If that option is not shown, open an issue titled "Security contact" with no details, and I will follow up.

Only the `main` branch is supported.
