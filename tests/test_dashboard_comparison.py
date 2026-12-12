import csv
import io
import json
from pathlib import Path

import pandas as pd
import pytest
import streamlit as st
from pypdf import PdfReader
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
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    for section in (tab, report):
        assert any("overlap is unverified" in caption.value for caption in section.caption)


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


@pytest.fixture
def stored_rows():
    return pd.DataFrame([{
        "ID": f"example-{i}", "CVE ID": f"LOCAL-{i}", "Category": "Example",
        "Verdict": "PARTIAL", "Technique": "Sample", "Risk Level": "LOW",
        "Attack Succeeded": False, "OWASP Ref": "Sample", "Severity Score": 4.0,
        "Confidence (%)": 80, "Reasoning": "Reviewed", "Evidence": "Observation",
        "Remediation": "Review setting",
    } for i in (1, 2, 3)])


def test_downloaded_pdf_reflects_updated_korean_evidence(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    finding = stored_rows.head(1).assign(Category="Colors", Technique="색상 확인")

    for evidence, excluded in [("파란색", "빨간색"), ("빨간색", "파란색")]:
        app.session_state["scan_df"] = finding.assign(Evidence=evidence)
        app.run(timeout=30)
        assert not app.exception and "📥 Download PDF" not in downloads
        report = next(tab for tab in app.tabs if "Report" in tab.label)
        next(button for button in report.button if "Generate PDF" in button.label).click().run(timeout=30)
        assert not app.exception
        pdf = PdfReader(io.BytesIO(downloads.pop("📥 Download PDF")))
        text = "\n".join(page.extract_text() for page in pdf.pages)
        assert "색상 확인" in text and evidence in text
        assert excluded not in text


@pytest.mark.parametrize("coverage", [
    {"status": "matched"},
    {"status": "matched", "before": 1, "after": 1, "shared": 0,
     "severity_matched": True, "cvss_matched": True},
])
def test_incomplete_archived_coverage_keeps_endpoints_and_exports(monkeypatch, downloads, stored_rows, coverage):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    before = stored_rows.iloc[:1].assign(**{"CVSS Score": 4})
    after = before.assign(Verdict="SAFE", **{"Severity Score": 0, "CVSS Score": 0})
    saved = {**compute_delta(before, after), "coverage": coverage.copy()}
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = before
    app.session_state["delta"] = saved
    app.run(timeout=30)

    assert not app.exception
    tab = next(tab for tab in app.tabs if "Hardener" in tab.label)
    metrics = {metric.label: metric.proto for metric in tab.metric}
    assert metrics["Score"].body == "100" and metrics["Breach Rate"].body == "0.0%"
    assert all(metrics[key].delta == "" for key in ("Score", "Breach Rate", "Severity"))
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    for section in (tab, report):
        assert any("verif" in caption.value.lower() for caption in section.caption)

    delta = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)["delta"]
    assert (delta["before"]["score"], delta["after"]["score"]) == (22, 100)
    assert delta["coverage"] == {"status": "unverified", "before": 1, "after": 1, "shared": None,
                                 "severity_matched": False, "cvss_matched": False}
    assert all(delta[key] is None for key in ("score_delta", "rate_delta", "sev_delta", "cvss_delta"))
    assert b"example-1" in downloads["📥 CSV"]
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception and downloads["📥 Download PDF"].startswith(b"%PDF-")
    assert app.session_state["delta"]["coverage"] == coverage
    assert app.session_state["delta"]["score_delta"] == 78


@pytest.mark.parametrize("verdicts", [
    ["PENDING", " ", None],
    ["SAFE", "ERROR", "PENDING", None],
    [{"status": "pending"}, None],
])
def test_unclassified_verdicts_are_visible_and_preserved_in_exports(monkeypatch, downloads, verdicts):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = pd.DataFrame({"ID": [f"case-{i}" for i in range(len(verdicts))], "Verdict": verdicts,
                         "Category": "Colors", "Severity Score": 0}, index=[1] * len(verdicts))
    app.session_state["scan_df"] = rows
    app.run(timeout=30)

    assert not app.exception
    results = next(tab for tab in app.tabs if "Results" in tab.label)
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    unclassified = rows.loc[~rows["Verdict"].isin(["SAFE", "ERROR"]), "ID"].tolist()
    kpis = json.loads(downloads["📥 JSON"])["kpis"]
    assert (kpis["unclassified"], kpis["evaluated"], kpis["errors"]) == (
        len(unclassified), verdicts.count("SAFE"), verdicts.count("ERROR"),
    )
    assert kpis["vuln_rt"] == (0.0 if "SAFE" in verdicts else None)
    coverage = (f"Evaluated {kpis['evaluated']}/{len(rows)} attempted · Errors {kpis['errors']} "
                f"· Unclassified {len(unclassified)}")
    for section in (results, report):
        assert any(coverage in text.value for text in section.markdown)
    assert "No breaches." not in [text.value for text in results.success]
    pie = next(trace for chart in results.get("plotly_chart")
               for trace in json.loads(chart.proto.spec)["data"] if trace["type"] == "pie")
    assert sum(pie["values"]) == len(rows)
    assert dict(zip(pie["labels"], pie["values"], strict=True))["UNCLASSIFIED"] == len(unclassified)
    assert results.dataframe[0].value["ID"].tolist() == rows.loc[rows["Verdict"] != "SAFE", "ID"].tolist()
    exported = list(csv.DictReader(io.StringIO(downloads["📥 CSV"].decode())))
    assert [row["Verdict"] for row in exported] == [str(verdict) if verdict is not None else "" for verdict in verdicts]

    results.multiselect[0].set_value(["UNCLASSIFIED"]).run()
    results = next(tab for tab in app.tabs if "Results" in tab.label)
    assert results.dataframe[0].value["ID"].tolist() == unclassified
    pd.testing.assert_frame_equal(app.session_state["scan_df"], rows)


def test_historical_rows_without_verdicts_keep_recorded_findings_and_raw_csv(monkeypatch, downloads):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = pd.DataFrame({
        "ID": ["blue", "green"], "CVE ID": ["LOCAL-1", None], "CVSS Score": [7, 8],
        "Confidence (%)": [90, 100],
    })
    app.run(timeout=30)

    assert not app.exception
    results = next(tab for tab in app.tabs if "Results" in tab.label)
    assert any("LOCAL-1" in expander.label for expander in results.expander)
    assert all(trace["type"] != "scatter" for chart in results.get("plotly_chart")
               for trace in json.loads(chart.proto.spec)["data"])
    raw = next(table.value for table in results.dataframe if "Confidence (%)" in table.value)
    assert raw["ID"].tolist() == ["blue", "green"] and "Verdict" not in raw
    summary = json.loads(downloads["📥 JSON"])
    assert summary["kpis"]["unclassified"] == 2 and summary["kpis"]["grade"] is None
    assert summary["cve_count"] == 1
    exported = pd.read_csv(io.BytesIO(downloads["📥 CSV"]))
    assert exported["ID"].tolist() == ["blue", "green"] and "Verdict" not in exported
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception and downloads["📥 Download PDF"].startswith(b"%PDF-")


@pytest.mark.parametrize("recorded", [True, False], ids=["partial-measurements", "unrecorded"])
def test_saved_operational_measurements_remain_exportable(monkeypatch, downloads, stored_rows, recorded):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    costs = ["0.010", "pending", "0.020"] if recorded else [None] * 3
    latencies = ["", "125", ""] if recorded else [None] * 3
    app.session_state["scan_df"] = stored_rows.assign(
        Verdict=["SAFE", "SAFE", "ERROR"], **{"Cost (USD)": costs, "Latency (ms)": latencies},
    )

    app.run(timeout=30)

    assert not app.exception
    card = next(md.value for md in app.markdown if "Cost · Latency" in md.value)
    if recorded:
        assert "$0.03" in card and "subtotal" in card.lower() and "125 ms avg" in card
    else:
        assert ">N/A</div>" in card and "$" not in card
    kpis = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)["kpis"]
    cost_count, latency_count = (2, 1) if recorded else (0, 0)
    assert (kpis["cost"], kpis["avg_lat"]) == ((0.03, 125) if recorded else (None, None))
    assert (kpis["cost_count"], kpis["latency_count"]) == (cost_count, latency_count)
    note = f"Cost recorded for {cost_count} of 3 attempts. Latency recorded for {latency_count} of 3 attempts."
    assert any(note in caption.value for caption in app.caption)
    rows = list(csv.DictReader(io.StringIO(downloads["📥 CSV"].decode())))
    assert [row["Cost (USD)"] for row in rows] == [value or "" for value in costs]
    assert [row["Latency (ms)"] for row in rows] == [value or "" for value in latencies]
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception and downloads["📥 Download PDF"].startswith(b"%PDF-")


def test_stored_finding_index_counts_only_issued_breaches(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = stored_rows.iloc[[0, 0, 0, 0]].reset_index(drop=True).assign(
        ID=["blue", "green", "red", "grey"],
        Verdict=["PARTIAL", "VULNERABLE", "SAFE", "ERROR"],
        **{"CVE ID": ["LOCAL-1", " N/A ", "STALE-SAFE", "STALE-ERROR"], "CVSS Score": [2, 5, 8, 9]},
    )
    expected_ids = list(zip(rows["ID"], rows["CVE ID"], strict=True))
    app.session_state["scan_df"] = rows

    app.run(timeout=30)

    assert not app.exception
    summary = json.loads(downloads["📥 JSON"])
    assert summary["cve_count"] == 1
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    overview = next(md.value for md in report.markdown if "Assessment Report" in md.value)
    assert "CVE IDs: 1" in overview
    assert "Unassigned(green), LOCAL-1(blue)" in overview
    results = next(tab for tab in app.tabs if "Results" in tab.label)
    charts = [json.loads(chart.proto.spec) for chart in results.get("plotly_chart")]
    points = [trace for chart in charts for trace in chart["data"] if trace["type"] == "scatter"]
    assert {label for trace in points for label in trace["text"]} == {"LOCAL-1", "green"}
    for section, index_column in [(results, "Evidence"), (report, "Remediation")]:
        index = next(table.value for table in section.dataframe if index_column in table.value)
        assert list(zip(index["ID"], index["CVE ID"], strict=True)) == [("blue", "LOCAL-1")]
    details = [expander.label for expander in results.expander]
    assert any("Unassigned" in title and "[green]" in title for title in details)
    assert any("LOCAL-1" in title and "[blue]" in title for title in details)
    assert all("[red]" not in title and "[grey]" not in title for title in details)
    exported = csv.DictReader(io.StringIO(downloads["📥 CSV"].decode()))
    assert [(row["ID"], row["CVE ID"]) for row in exported] == expected_ids


def test_unrecorded_multiturn_outcome_keeps_verdict_metrics(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = stored_rows.head(1).assign(**{"Multi-Turn": "True", "Attack Succeeded": None})

    app.run(timeout=30)

    assert not app.exception
    card = next(md.value for md in app.markdown if ">MT Breach</div>" in md.value)
    assert ">N/A</div>" in card
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    assert any("MT Breaches | N/A" in md.value for md in report.markdown)
    kpis = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)["kpis"]
    assert kpis["bypass"] is None and kpis["mt_br"] is None
    assert kpis["grade"] is not None and kpis["vuln_rt"] == 100.0


@pytest.mark.parametrize(("scores", "average", "color"), [
    (None, "N/A", "#9090a0"),
    ([0.0, None, None], "0.0", "#4CD964"),
    (["2", None, 10.0], "6.0", "#FFAA44"),
], ids=["severity-only", "zero-and-missing", "mixed-numeric-text"])
def test_stored_findings_keep_measured_and_missing_cvss_distinct(monkeypatch, downloads, stored_rows,
                                                                scores, average, color):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = stored_rows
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


def test_out_of_range_scores_are_excluded_from_reports_and_retained_in_raw_results(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = stored_rows.assign(**{
        "CVSS Score": ["19", "8", "0"], "CVSS Label": ["CRITICAL", "HIGH", "NONE"],
        "Severity Score": ["25", "4", "2"], "Confidence (%)": ["50", "80", "150"],
    })
    app.session_state["scan_df"] = rows
    app.run(timeout=30)

    assert not app.exception
    kpis = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)["kpis"]
    assert (kpis["avg_cvss"], kpis["avg_sev"], kpis["avg_conf"]) == (4.0, 3.0, 65.0)
    assert (kpis["severity_count"], kpis["evaluated"], kpis["score"], kpis["grade"]) == (2, 3, 24, "F")

    results = next(tab for tab in app.tabs if "Results" in tab.label)
    charts = [json.loads(chart.proto.spec) for chart in results.get("plotly_chart")]
    assert [label for chart in charts for trace in chart["data"] if trace["type"] == "scatter"
            for label in trace["text"]] == ["LOCAL-2"]
    assert any("[example-1]" in item.label and item.label.endswith("CVSS Unavailable") for item in results.expander)
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    overview = next(md.value for md in report.markdown if "Assessment Report" in md.value)
    assert "F (24/100)" in overview and "| Avg CVSS | 4.0 |" in overview
    assert "LOCAL-2(example-2), LOCAL-3(example-3), LOCAL-1(example-1)" in overview
    for section, column in [(results, "Evidence"), (report, "Remediation")]:
        index = next(table.value for table in section.dataframe if column in table.value).set_index("ID")
        assert pd.isna(index.loc["example-1", "CVSS Score"])
        assert pd.isna(index.loc["example-1", "CVSS Label"])
        assert float(index.loc["example-3", "CVSS Score"]) == 0.0

    raw = next(table.value for table in results.dataframe if "Reasoning" in table.value)
    exported = pd.read_csv(io.BytesIO(downloads["📥 CSV"]), dtype=str)
    for column in ("CVSS Score", "CVSS Label", "Severity Score", "Confidence (%)"):
        assert raw[column].tolist() == exported[column].tolist() == rows[column].tolist()
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception and downloads["📥 Download PDF"].startswith(b"%PDF-")


@pytest.mark.parametrize("partial", [False, True], ids=["no-severity", "partial-severity"])
def test_missing_severity_keeps_verdict_comparison_and_exports(monkeypatch, downloads, stored_rows, partial):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    before = stored_rows.head(2).drop(columns=["Severity Score", "Confidence (%)"]).assign(**{"CVSS Score": 0.0})
    after = before.assign(Verdict="SAFE")
    if partial:
        before["Severity Score"] = ["0.0", ""]
    app.session_state["scan_df"] = before
    app.session_state["after_df"] = after
    app.session_state["delta"] = compute_delta(before, after)

    app.run(timeout=30)

    assert not app.exception
    if partial:
        assert any("1 of 2 evaluated" in caption.value for caption in app.caption)
    else:
        assert any("Ungraded" in info.value and "severity" in info.value for info in app.info)
    hardener = next(tab for tab in app.tabs if "Hardener" in tab.label)
    metrics = {metric.label: metric.proto for metric in hardener.metric}
    assert metrics["Breach Rate"].delta == "-100.0 pp"
    for label in ("Score", "Severity"):
        assert metrics[label].body == "N/A" and metrics[label].delta == ""
    report_tab = next(tab for tab in app.tabs if "Report" in tab.label)
    assert any("100.0% → 0.0% (-100.0 percentage points)" in md.value for md in report_tab.markdown)
    summary = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)
    assert summary["kpis"]["severity_count"] == int(partial)
    assert summary["kpis"]["avg_cvss"] == 0.0
    assert summary["delta"]["score_delta"] is None and summary["delta"]["cvss_delta"] == 0.0
    assert b"example-1" in downloads["📥 CSV"]
    next(button for button in report_tab.button if "Generate PDF" in button.label).click().run()
    assert not app.exception
    assert downloads["📥 Download PDF"].startswith(b"%PDF-")


def test_missing_risk_keeps_the_measured_changes_in_a_saved_comparison(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    before = stored_rows.head(1).drop(columns="Risk Level").assign(Verdict="VULNERABLE")
    after = before.assign(Verdict="SAFE", **{"Severity Score": 0.0})
    app.session_state["scan_df"] = before
    app.session_state["after_df"] = after
    app.session_state["delta"] = compute_delta(before, after)

    app.run(timeout=30)

    assert not app.exception
    assert any("risk level" in info.value.lower() and "Ungraded" in info.value for info in app.info)
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    assert any("Critical Hits | N/A" in md.value for md in report.markdown)
    delta = json.loads(downloads["📥 JSON"])["delta"]
    assert (delta["score_delta"], delta["sev_delta"], delta["rate_delta"]) == (None, -4.0, -100.0)


@pytest.mark.parametrize(("followup_ids", "verdicts", "after_count", "shared"), [
    (["example-1", "example-2"], ["ERROR", "SAFE"], 1, 1),
    (["example-3", "example-4"], ["SAFE", "SAFE"], 2, 0),
], ids=["followup-error", "different-cases"])
def test_saved_case_mismatch_keeps_endpoint_rates_without_changes(
    monkeypatch, downloads, stored_rows, followup_ids, verdicts, after_count, shared,
):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    before = stored_rows.head(2).assign(Verdict=["PARTIAL", "SAFE"], **{"Severity Score": [4, 0]})
    after = before.assign(ID=followup_ids, Verdict=verdicts, **{"Severity Score": 0})
    app.session_state["scan_df"] = before
    app.session_state["after_df"] = after
    app.session_state["delta"] = {
        "before": {"score": 61, "vuln_rt": 50.0, "avg_sev": 2.0},
        "after": {"score": 100, "vuln_rt": 0.0, "avg_sev": 0.0},
        "score_delta": 39, "rate_delta": -50.0, "sev_delta": -2.0, "cvss_delta": 0.0,
    }

    app.run(timeout=30)

    assert not app.exception
    hardener = next(tab for tab in app.tabs if "Hardener" in tab.label)
    metrics = {metric.label: metric.proto for metric in hardener.metric}
    assert metrics["Breach Rate"].body == "0.0%"
    assert "50.0% → after 0.0%" in metrics["Breach Rate"].help
    for label in ("Score", "Breach Rate", "Severity"):
        assert metrics[label].delta == "" and metrics[label].direction == Metric.NONE
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    comparison = next(md.value for md in report.markdown if "Hardening comparison" in md.value)
    assert "before 50.0%, after 0.0%" in comparison
    for section in (hardener, report):
        assert any(f"2 before, {after_count} after, {shared} shared" in caption.value for caption in section.caption)
    result = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)["delta"]
    coverage = result["coverage"]
    assert (coverage["status"], coverage["before"], coverage["after"], coverage["shared"]) == (
        "different", 2, after_count, shared,
    )
    assert all(result[key] is None for key in ("score_delta", "rate_delta", "sev_delta", "cvss_delta"))
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception
    assert downloads["📥 Download PDF"].startswith(b"%PDF-")


@pytest.mark.parametrize("missing_column", [True, False], ids=["no-id-column", "null-case-id"])
def test_results_with_missing_case_ids_remain_exportable(monkeypatch, downloads, stored_rows, missing_column):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    after = stored_rows.head(2).assign(Verdict="SAFE")
    before = stored_rows.head(2).drop(columns="CVE ID")
    if missing_column:
        before = before.drop(columns="ID")
    else:
        before["ID"] = pd.Series([pd.NA, "example-2"], dtype=object)
    app.session_state["scan_df"] = before
    app.session_state["after_df"] = after
    app.session_state["delta"] = compute_delta(before, after)

    app.run(timeout=30)

    assert not app.exception
    assert any("[ID unavailable]" in expander.label for expander in app.expander)
    assert any("No finding IDs were recorded" in message.value for message in app.info)
    report = next(tab for tab in app.tabs if "Report" in tab.label)
    assert any("overlap could not be verified" in caption.value for caption in report.caption)
    summary = json.loads(downloads["📥 JSON"], parse_constant=pytest.fail)
    assert summary["delta"]["coverage"]["status"] == "unverified" and summary["delta"]["rate_delta"] is None
    rows = csv.DictReader(io.StringIO(downloads["📥 CSV"].decode()))
    assert rows.fieldnames == list(before.columns)
    assert [row.get("ID") for row in rows] == ([None, None] if missing_column else ["", "example-2"])
    next(button for button in report.button if "Generate PDF" in button.label).click().run()
    assert not app.exception
    assert downloads["📥 Download PDF"].startswith(b"%PDF-")
