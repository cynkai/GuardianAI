# Run and test it

## Quick Start

Requires Python 3.13 or 3.14 (both are tested in CI).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

The app listens on this computer only (`localhost`, set in `.streamlit/config.toml`),
because it uses the key from `.env` without asking. See [SECURITY.md](../SECURITY.md).

- **No API key needed to look around:** open the **Results** tab and click
  **Load Sample Results** to explore every dashboard and export a PDF report with
  sample data.
- **Live scans** need a Gemini API key: `cp .env.example .env` and set
  `GEMINI_API_KEY`, or paste a key into the sidebar. A scan calls the Gemini API
  for every payload (target + judge), so it uses your quota.
- Models default to Google's `gemini-flash-latest` (target) and `gemini-pro-latest`
  (judge) aliases; choose **Custom model ID…** in the sidebar to pin another model.

## Project Structure & Tests

```
app.py              Streamlit UI, charts, scan orchestration
guardian/
  config.py         model choices, pricing assumptions, verdict styling
  dataset.py        attack payloads + OWASP 2025 / MITRE ATLAS reference names
  engine.py         Gemini calls: fire, judge (with output normalisation), tree, harden
  scoring.py        CVSS v3.1, KPIs and grade, CVE-style IDs, statistics
  report.py         CSV and PDF export
tests/              pytest suite (no API calls)
```

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium --only-shell
python -m pytest
```

The tests pin the logic the dashboards report: CVSS v3.1 base scores against reference
vectors, KPIs and grades, Wilson intervals, Fisher and chi-square p-values, parsing of the judge's
JSON (using a fake Gemini client), PDF/CSV export, and the dataset's OWASP/ATLAS IDs.
GitHub Actions runs them on every push.
