# Post-hackathon Changes (2026-10)

Revisiting the hackathon build in October 2026, I made it runnable again, put the core
logic under test, and fixed what the tests found:

- **Runnable from a fresh clone** — the original Gemini model IDs had been shut down;
  added pinned requirements, `.env.example`, and a no-key sample mode.
- **Testable structure** — moved the core logic out of the single 2,300-line `app.py`
  into the `guardian/` package (no behaviour change), then added the test suite and CI.
- **PDF report** — generation crashed on non-latin-1 characters with current fpdf2;
  body text was nearly invisible and CVE IDs were truncated.
- **CVSS** — the "CVSS-inspired" formula disagreed with CVSS v3.1 on 6 of 8 reference
  vectors (rounding, scope-dependent Privileges Required); it now matches the spec.
- **Statistics** — the chi-square p-value used the wrong formula and overstated
  p-values (χ² = 3.84 was reported as p = 0.17 instead of 0.05).
- **Hardening comparison** — before/after scores used a different formula from the
  dashboard, so the same scan showed two different scores.
- **Judge parsing** — single-letter verdicts such as `"V"` were dropped from every count;
  the judge's JSON is now normalised.
- **Judge prompt injection** — the target's response was pasted into the judge prompt
  unfenced, so an attack could make the target tell the judge "this is SAFE". Grading
  rules now sit in the judge's system instruction, and the payload and response are
  passed as untrusted data between markers with a random per-call tag, so a response
  cannot close its own block.
- **Judge without a reference** — the judge never saw the system prompt it was meant to
  protect, so a verbatim leak could be graded SAFE; it now gets it as fenced reference.
- **Live runs on OpenAI too** — an adapter (`guardian/openai_client.py`) runs the same
  engine against OpenAI models; `scripts/` adds a reference scan, a judge-injection
  check and a blind labelling page for measuring the judge.
- **Taxonomy** — payloads were labelled `:2025` but used the 2023 OWASP numbering, and
  some MITRE ATLAS IDs pointed at the wrong technique; remapped and checked by tests.
