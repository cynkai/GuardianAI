# What GuardianAI does

- [Overview](#overview)
- [Motivation](#motivation)
- [Core Features](#core-features)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)

## Overview

GuardianAI lets a developer test how well their own AI service resists attacks.
It sends a dataset of adversarial prompts at a **target model**, then a separate
**judge model** analyzes each response in context and rules whether the model was
`VULNERABLE`, `PARTIAL`, or `SAFE`. Findings are scored, reported, and used to
auto-generate a hardened system prompt.

Each payload is tagged with an **OWASP Top 10 for LLM Applications (2025)** entry and a
**MITRE ATLAS** technique.

## Motivation

As LLMs are deployed in real services, jailbreaks, prompt injection, and data-leak
attempts grow more sophisticated — moving well beyond simple keyword filtering into
subtle, context-dependent bypasses. Developers need a way to probe their own service's
defenses before attackers do. GuardianAI explores a lightweight, automated red-team
workflow for exactly that.

## Core Features

- **Attack dataset** — 25 adversarial payloads in 10 attack categories (e.g. Base64
  encoding, role-play jailbreaks, multi-turn attacks), mapped to five OWASP LLM 2025
  entries (LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06
  Excessive Agency, LLM07 System Prompt Leakage, LLM09 Misinformation) and nine MITRE
  ATLAS techniques.
- **LLM-as-a-Judge** — instead of plain string matching, a judge model reads the
  target's response in context and returns a structured JSON verdict.
- **Interactive defense testing** — enter a custom defensive system prompt and
  validate its resilience in real time.
- **Adaptive Attack Tree** — depth-3 recursive self-escalation: when an attack is
  blocked, the engine mutates it into a harder variant and retries.
- **CVSS v3.1 scoring** — the judge proposes a base vector per finding; the app computes
  its CVSS v3.1 base score (checked against reference vectors) and an overall grade.
- **CVE-style finding index** — each finding gets an internal `RTAI-YYYY-NNN` ID for
  tracking (a CVE-like format, not a registered CVE).
- **Auto-Hardener** — generates a hardened system prompt from the findings, with a
  before/after re-scan to validate the fix.
  A changed draft clears the previous comparison from the dashboard and reports until
  you run a new follow-up. An identical draft, an empty response or a failed request
  keeps the last valid draft and comparison.
  A follow-up requires both model IDs to match the baseline. If you change either
  selection, restore the original IDs or run a new baseline. Sample results are for preview.
- **Session history** — In **History**, hover over a point to see how many attempts were
  evaluated. The session log and **History CSV** include scores, model IDs, attempts,
  evaluated results, errors, unclassified attempts and the number of valid severity scores.
  Older runs leave unrecorded counts blank. A new scan or sample keeps this log and clears
  the previous chat, tree and reproducibility results, prompt draft, comparison and cached PDF.
  Download any reports or drafts you want to keep first.
- **Reproducibility** — Each repeat collects a new response and judgment. If any repeat
  fails, the case is marked **Incomplete**. Only fully evaluated cases count as stable
  or mixed. Agreement and majority require at least two usable verdicts. Agreement is
  the share with the most common verdict, and a majority must exceed half. Failed
  repeats are excluded from the severity and confidence statistics.
- **Statistics** — Each category is compared with the other evaluated categories combined.
  If any expected cell count is below 5, the dashboard uses
  [Fisher's two-sided exact test](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.fisher_exact.html).
  Otherwise it uses Pearson's chi-square test. The table shows the selected test and its
  p-value. Highlights use the unrounded value. Each circle represents the number of evaluated
  cases at that breach rate and effect size (Cramér's V). Hover to see the individual
  results for categories that share a point.
- **Review individual results** — In **Results → Full Results**, select a row to read the
  recorded evidence, reasoning and remediation. The attempt number follows the original
  row order, even after sorting or filtering. All-SAFE runs show every row by default.
  For mixed results, clear **Filter Verdict** to include SAFE rows. The filter only
  affects this table and its details. The report CSV always includes all attempts.
- **Ask Results** — Each question sends the scan summary and a limited excerpt of
  complete rows to the selected judge. Previous chat messages are excluded. You can
  read or clear the chat offline. If a request fails or the answer is empty or cut
  short, the last question stays available under **Retry question**. Retrying makes
  a new request. Asking a new question, clearing the chat or replacing the results
  discards the previous retry.
- **Offline review** — export work in progress from the [labelling page](../reports/README.md#annotate-a-new-set-of-responses)
  and use **Restore labels** to resume in another browser. Only blank cards with matching
  evidence are filled. **Clear choice** returns an item to unreviewed.
  Tabs that share browser storage reflect edits and cleared choices for matching cards.
  If another tab changed a card before your edit, check the updated choice and try again.
- **Reporting** — exportable CSV / JSON / PDF executive reports. CSV neutralizes formula-like text for spreadsheet viewing and preserves numeric scores.
  The dashboard and PDF use the recorded target and judge IDs. Missing IDs appear as
  `Not recorded` and as `null` in the dashboard JSON fields `target` and `judge`.
  New comparisons include `delta.after_models`. A conflicting or incomplete pair
  excludes the comparison. Older comparisons without this field remain visible with
  a note that the follow-up IDs were not recorded. Matching IDs cannot establish
  that a provider used the same revision behind a model alias.
  In the JSON summary, the total number of attempts is the sum of `evaluated` (VULNERABLE,
  PARTIAL or SAFE), `errors` (ERROR) and `unclassified` (missing or unrecognized verdict).
  Only evaluated attempts contribute to the breach rate and grade. With none evaluated,
  the JSON score, grade and breach rate are `null`. The full CSV keeps all attempts.
  Severity and CVSS use a 0–10 scale, and confidence uses 0–100%. Reports exclude
  out-of-range values and booleans from measurements. The full results CSV retains those inputs.
  Cost and average latency include recorded measurements from all attempts, including errors.
  The JSON fields `cost_count` and `latency_count` give the number of measurements for each.
  A partial cost is a subtotal. A metric with no measurements is `null`.
  Saved success and multi-turn flags accept booleans and 0/1 values, including their
  text forms. If missing or unrecognized flags leave a count undetermined, its JSON value is `null`.
  If a saved comparison claims the same cases were evaluated but its overlap counts disagree,
  the report shows both runs' values and exports their changes as `null`.
  Korean text in PDFs is searchable offline. Long index entries appear in full under Detailed Findings.
  The bundled [Gothic A1 Regular](https://github.com/google/fonts/tree/3ab2d94b73baca0964033f6bcb0346fdba01a374/ofl/gothica1)
  font is distributed under the [SIL Open Font License 1.1](../assets/fonts/OFL.txt).

## Architecture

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

## Tech Stack

- Python
- Streamlit (UI)
- Google Gemini API (`google-genai` SDK)
- Plotly (visualization), fpdf2 (PDF reports), pandas / numpy
