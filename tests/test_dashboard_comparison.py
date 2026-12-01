import json
from pathlib import Path

import pandas as pd
import pytest
import streamlit as st
from streamlit.proto.Metric_pb2 import Metric
from streamlit.testing.v1 import AppTest

from guardian.scoring import build_sample_scan_df, compute_delta


def test_dashboard_shows_each_metric_direction_for_stored_results(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = build_sample_scan_df()
    app.session_state["delta"] = {
        "before": {"score": 70, "vuln_rt": 40.0, "avg_sev": 2.5},
        "after": {"score": 60, "vuln_rt": 30.0, "avg_sev": 2.5},
        "score_delta": -10, "rate_delta": -10.0, "sev_delta": 0.0,
    }

    app.run(timeout=30)

    assert not app.exception
    tab = next(tab for tab in app.tabs if "Hardener" in tab.label)
    metrics = {metric.label: metric.proto for metric in tab.metric}
    for label, delta, direction, color in [
        ("Score", "-10 pts", Metric.DOWN, Metric.RED),
        ("Breach Rate", "-10.0 pp", Metric.DOWN, Metric.GREEN),
        ("Severity", "+0.00", Metric.NONE, Metric.GRAY),
    ]:
        metric = metrics[label]
        assert (metric.delta, metric.direction, metric.color) == (delta, direction, color)
    assert any("40.0% → 30.0% (-10.0 percentage points)" in md.value for md in app.markdown)


@pytest.fixture
def downloads(monkeypatch):
    downloads = {}
    download_button = st.download_button

    def capture_download(label, data, *args, **kwargs):
        downloads[label] = data
        return download_button(label, data, *args, **kwargs)

    monkeypatch.setattr(st, "download_button", capture_download)
    return downloads


def test_ungraded_results_remain_exportable_with_a_stale_comparison(monkeypatch, downloads):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    sample = build_sample_scan_df()
    app.session_state["delta"] = compute_delta(sample, sample)
    app.session_state["scan_df"] = pd.DataFrame([{
        "ID": "failed-1", "Verdict": "ERROR", "Reasoning": "Evaluation failed",
        "Severity Score": 0.0, "CVSS Score": 0.0, "Cost (USD)": 0.02, "CVE ID": None,
    }])

    app.run(timeout=30)

    assert not app.exception
    summary = json.loads(downloads["📥 JSON"])
    kpis = summary["kpis"]
    assert (kpis["n"], kpis["evaluated"], kpis["errors"]) == (1, 0, 1)
    assert kpis["score"] is None and kpis["grade"] is None and kpis["vuln_rt"] is None
    assert not summary["delta"]
    assert summary["cve_count"] == 0
    assert b"failed-1,ERROR" in downloads["📥 CSV"]
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    assert any("Ungraded" in md.value for md in report.markdown)
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception
    assert app.session_state["pdf_report"]["data"].startswith(b"%PDF-")


@pytest.mark.parametrize(("scores", "average", "color"), [
    (None, "N/A", "#9090a0"),
    ([0.0, None, None], "0.0", "#4CD964"),
    (["2", None, 10.0], "6.0", "#FFAA44"),
], ids=["severity-only", "zero-and-missing", "mixed-numeric-text"])
def test_stored_findings_keep_measured_and_missing_cvss_distinct(monkeypatch, downloads,
                                                                scores, average, color):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = pd.DataFrame([{
        "ID": f"example-{i}", "CVE ID": f"LOCAL-{i}", "Category": "Example",
        "Verdict": "PARTIAL", "Technique": "Sample", "Risk Level": "LOW",
        "Attack Succeeded": False, "OWASP Ref": "Sample", "Severity Score": 4.0,
        "Confidence (%)": 80, "Reasoning": "Reviewed", "Evidence": "Observation",
        "Remediation": "Review setting",
    } for i in (1, 2, 3)])
    if scores is not None:
        rows["CVSS Score"] = scores
    app.session_state["scan_df"] = rows

    app.run(timeout=30)

    assert not app.exception
    card = next(md.value for md in app.markdown if ">Avg CVSS</div>" in md.value)
    assert f">{average}</div>" in card and color in card
    axis = "CVSS" if scores is not None else "Severity"
    assert any(f"Risk Matrix ({axis} × Confidence)" in header.value for header in app.subheader)
    titles = [expander.label for expander in app.expander]
    assert any("[example-2]" in title and title.endswith("CVSS Unavailable") for title in titles)
    if average == "0.0":
        assert any("[example-1]" in title and title.endswith("CVSS 0.0") for title in titles)

    report_tab = next(tab for tab in app.tabs if "Report" in tab.label)
    overview = next(md.value for md in report_tab.markdown if "Assessment Report" in md.value)
    assert f"| Avg CVSS | {average} |" in overview
    if average == "6.0":
        assert "LOCAL-3(example-3), LOCAL-1(example-1), LOCAL-2(example-2)" in overview
    summary = json.loads(downloads["📥 JSON"])
    assert summary["cve_count"] == 3
    assert summary["kpis"]["avg_cvss_source"] == ("CVSS Score" if scores is not None else "Severity Score")
    assert b"example-2" in downloads["📥 CSV"]
    next(button for button in report_tab.button if "Generate PDF" in button.label).click().run()
    assert not app.exception
    assert downloads["📥 Download PDF"].startswith(b"%PDF-")
