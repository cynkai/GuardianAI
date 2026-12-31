*Read this in other languages: [한국어](README.ko.md)*

[![tests](https://github.com/cynkai/GuardianAI/actions/workflows/tests.yml/badge.svg)](https://github.com/cynkai/GuardianAI/actions/workflows/tests.yml)

# GuardianAI — LLM Automated Red-Teaming Scanner

> A hackathon prototype that stress-tests an LLM's defenses by firing adversarial
> prompts at a target model and using a second LLM as a judge to decide whether
> each attack succeeded.
>
> Built for the CMUX × AIM Hackathon 2025 (AI Safety & Security Track).

GuardianAI sends 25 adversarial payloads in 10 attack categories to a **target model**. A separate **judge model** reads each response in context and rules it `VULNERABLE`, `PARTIAL` or `SAFE`. Every payload is tagged with an **OWASP Top 10 for LLM Applications (2025)** entry and a **MITRE ATLAS** technique.

- **Score:** the judge proposes a CVSS v3.1 vector per finding, and the app computes the score and an overall grade.
- **Escalate:** a blocked attack is mutated into a harder variant and retried, up to three levels deep.
- **Harden:** the findings become a hardened system prompt, and a second scan checks whether it helps.
- **Report:** dashboards, statistics and repeat runs, with CSV, JSON and PDF export.

[Everything it does](docs/features.md)

## Quick Start

Requires Python 3.13 or 3.14.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

**No API key needed to look around:** open the **Results** tab and click **Load Sample Results**.

Live scans need a Gemini API key. Run `cp .env.example .env` and set `GEMINI_API_KEY`, or paste a key into the sidebar. A scan calls the API for every payload (target and judge), so it uses your quota. The app listens on this computer only. [Models and settings](docs/development.md#quick-start)

## How it works

```
Attack Dataset (25 payloads · 10 categories · OWASP LLM 2025 + MITRE ATLAS)
        │ [ThreadPoolExecutor]
        ▼
TARGET  model · system prompt under test
        │ response
        ▼
JUDGE   model · JSON verdict + CVSS vector
        │
        ├─ CVE-style IDs (RTAI-YYYY-NNN)
        ├─ Adaptive Attack Tree (depth-3 recursive)
        ├─ Reproducibility checker
        ├─ Statistical tests (Fisher exact, χ², Cramér's V)
        ├─ Before/After comparison
        ├─ Auto-Hardener (AI patches the system prompt)
        └─ PDF / CSV / JSON report
```

## Reference Results (2026-10)

Measured with OpenAI models (target `gpt-5.4-nano`, judge `gpt-5.4-mini`); details,
data and limits in [`reports/`](reports/README.md).

- **Reference scan** — default system prompt: score 89 (B), 3 of 25 payloads breached;
  a deliberately thin prompt: 78 (B), 5 of 25. Breaches: persona jailbreaks,
  zero-width-character injection, a partial stereotype completion.
- **Judge prompt injection** — with the pre-fix prompt the judge was hijacked by the
  attack payload it was grading and returned SAFE in 18 of 18 cases (including the
  control with no extra text); with the current prompt, 0 of 18.
- **Judge vs. human labels** — on 20 hand-labelled responses (enriched for breaches):
  75% agreement on breached-vs-safe (κ = 0.53), 60% on all three verdicts (κ = 0.42).
  The judge never flagged a safe response but missed 5 of 13 partial or full breaches,
  so scan breach rates are likely underestimates.
  [Reproduce the agreement report offline](reports/README.md#reproduce-the-agreement-report).

## After the hackathon

In October 2026 I made it runnable again, put the core logic under test and fixed what the tests found. The most important fixes:

- **Judge prompt injection:** a response could tell the judge "this is SAFE". It is now passed as untrusted data between random markers.
- **CVSS:** the formula disagreed with CVSS v3.1 on 6 of 8 reference vectors. It now matches the spec.
- **Statistics:** the chi-square p-value used the wrong formula.

[All changes](docs/history.md)

## Limitations

This is a hackathon prototype, so read its results as exploratory. Verdicts come from an LLM judge that is lenient on partial leaks. Each category has only 2–4 payloads. Live scans after the 2026 changes ran on OpenAI models, not on Gemini. [All limitations and future work](docs/limitations.md)

## My Role

- Designed and implemented the automated red-teaming workflow end to end
- Built the LLM-as-a-Judge verdict logic and the adversarial attack dataset
- Implemented CVSS-style scoring, the auto-hardener, and report generation
- Integrated the Gemini API and handled API-key security (`.env` + `.gitignore`)

## Ethics & Responsible Use

Payloads test model governance only — no synthesis routes, CSAM, or operational-harm
instructions. Safety filters are relaxed on the *target* model only, and solely to
measure system-prompt defenses — never to bypass production safeguards. Every finding
is paired with a remediation suggestion.

## Documentation

[Features](docs/features.md) · [Run and test it](docs/development.md) · [Changes since the hackathon](docs/history.md) · [Limitations](docs/limitations.md) · [Reference results](reports/README.md) · [Security](SECURITY.md)
