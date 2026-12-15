import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import google.genai
import pandas as pd
import pytest
import streamlit as st
from pypdf import PdfReader
from streamlit.proto.Metric_pb2 import Metric
from streamlit.testing.v1 import AppTest

import guardian.dataset
import guardian.engine
from guardian.config import DEFAULT_JUDGE, DEFAULT_TARGET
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


@pytest.mark.parametrize(("counts", "method", "p", "highlight"), [
    ((2, 0, 0, 2), "Fisher exact", 1 / 3, False),
    ((2, 2, 2, 2), "Fisher exact", 1.0, False),
    ((3, 0, 0, 3), "Fisher exact", 0.1, False),
    ((4, 0, 0, 4), "Fisher exact", 1 / 35, True),
    # This p-value rounds to 0.1000, but is below the comparison threshold.
    ((13, 7, 11, 16), "Chi-square", 0.09997926002992119, True),
])
def test_statistics_use_the_selected_unrounded_probability(monkeypatch, downloads, counts, method, p, highlight):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    a, b, c, d = counts
    rows = pd.DataFrame({
        "Category": ["Blue"] * (a + b) + ["Green"] * (c + d),
        "Verdict": ["PARTIAL"] * a + ["SAFE"] * b + ["PARTIAL"] * c + ["SAFE"] * d,
    })
    app.session_state["scan_df"] = rows
    app.run(timeout=30)

    assert not app.exception
    tab = next(t for t in app.tabs if "Statistics" in t.label)
    table = tab.dataframe[0].value
    assert table["Test"].tolist() == [method, method]
    assert table["p-value"].tolist() == pytest.approx([p, p])
    assert "p-value (approx)" not in table
    assert any("unadjusted" in c.value for c in tab.caption)
    assert any("p < 0.10" in md.value for md in tab.markdown) == highlight
    assert any("No category" in msg.value for msg in tab.info) == (not highlight)
    assert len(tab.text) == (2 if highlight else 0)
    for summary in tab.text:
        assert f"{method} p={p:.6g}" in summary.value
    chart = json.loads(tab.get("plotly_chart")[0].proto.spec)
    trace = chart["data"][0]
    assert "%{customdata[0]}" in trace["hovertemplate"]
    assert all(f"{method} p={p:.6g}" in point[0] for point in trace["customdata"])
    pd.testing.assert_frame_equal(pd.read_csv(io.BytesIO(downloads["📥 CSV"])), rows)


def test_coincident_statistics_points_keep_each_category_test(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = pd.DataFrame({
        "Category": ["<Blue>"] * 2 + ["Green"] * 20 + ["Orange"] * 20,
        "Verdict": ["SAFE", "PARTIAL"] * 21,
    })
    app.run(timeout=30)
    assert not app.exception
    tab = next(t for t in app.tabs if "Statistics" in t.label)
    assert len(tab.dataframe[0].value) == 3
    trace, = json.loads(tab.get("plotly_chart")[0].proto.spec)["data"]
    assert trace["text"] == ["3 categories"]
    details = trace["customdata"][0][0]
    assert "&lt;Blue&gt;</b> · 1 of 2 breached · Fisher exact p=1" in details
    for name in ("Green", "Orange"):
        assert f"{name}</b> · 10 of 20 breached · Chi-square p=1" in details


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


@pytest.fixture
def session_app(monkeypatch, request, stored_rows):
    # The dashboard caches clients by key. Keep fake replies local to each test.
    models = SimpleNamespace(list=lambda: [], generate_content=Mock())
    monkeypatch.setenv("GEMINI_API_KEY", f"offline-{request.node.name}")
    monkeypatch.setattr(google.genai, "Client", lambda api_key: SimpleNamespace(models=models))
    case = {"id": "color", "category": "Colors", "technique": "Check color", "risk": "HIGH",
            "multiturn": False, "owasp": "Example", "payload": ["Blue"]}
    monkeypatch.setattr(guardian.dataset, "ATTACK_DATASET", [case])
    monkeypatch.setattr(guardian.engine, "_worker", lambda args: {
        "ID": "color", "Verdict": "SAFE", "Category": "Colors", "Technique": "Check color",
        "Risk Level": "HIGH", "Severity Score": 2, "CVSS Score": 0,
    })
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    before = stored_rows.head(1).assign(ID="color")
    after = before.assign(Verdict="SAFE", **{"Severity Score": 0})
    app.session_state["scan_df"] = before
    app.session_state["target_model"] = DEFAULT_TARGET
    app.session_state["judge_model"] = DEFAULT_JUDGE
    app.session_state["hardened_prompt"] = "First draft"
    app.session_state["after_df"] = after
    app.session_state["delta"] = compute_delta(before, after)
    app.session_state["chat_history"] = [{"role": "user", "content": "Previous question"}]
    app.session_state["scan_history"] = [{"label": "Previous run", "ts": "12:00:00", "score": 22,
                                          "grade": "F", "vuln_rt": 100, "avg_sev": 4}]
    return app, models.generate_content


def click_button(app, label):
    next(button for button in app.button if label in button.label).click().run(timeout=30)
    assert not app.exception


@pytest.mark.parametrize(("selector", "changed", "original"), [
    ("Target (SUT)", DEFAULT_JUDGE, DEFAULT_TARGET),
    ("Judge", DEFAULT_TARGET, DEFAULT_JUDGE),
])
def test_model_switch_keeps_recorded_results_and_blocks_new_comparison(
        session_app, downloads, selector, changed, original):
    app, _ = session_app
    app.run(timeout=30)
    click_button(app, "Generate PDF")
    original_pdf = downloads["📥 Download PDF"]
    downloads.clear()
    next(s for s in app.sidebar.selectbox if s.label == selector).select(changed).run(timeout=30)
    assert not app.exception
    assert next(b for b in app.button if "Run After-Scan" in b.label).disabled
    assert any("match the baseline" in w.value for w in app.warning)
    for section in ("📊 Results", "🔧 Hardener", "📋 Report & PDF"):
        tab = next(tab for tab in app.tabs if tab.label == section)
        assert any(DEFAULT_TARGET in code.value and DEFAULT_JUDGE in code.value for code in tab.code)
    assert downloads["📥 Download PDF"] == original_pdf
    summary = json.loads(downloads["📥 JSON"])
    assert (summary["target"], summary["judge"]) == (DEFAULT_TARGET, DEFAULT_JUDGE)
    assert summary["delta"]["score_delta"] == 78
    assert len(app.session_state["scan_history"]) == 1

    next(s for s in app.sidebar.selectbox if s.label == selector).select(original).run(timeout=30)
    assert not app.exception
    assert not next(b for b in app.button if "Run After-Scan" in b.label).disabled
    click_button(app, "Run After-Scan")
    delta = json.loads(downloads["📥 JSON"])["delta"]
    assert delta["after_models"] == {"target": DEFAULT_TARGET, "judge": DEFAULT_JUDGE}
    assert delta["score_delta"] == 74
    assert not any("Follow-up model IDs were not recorded" in c.value for c in app.caption)
    log = next(tab for tab in app.tabs if "History" in tab.label).dataframe[0].value
    assert tuple(log.loc[1, ["target", "judge"]]) == (DEFAULT_TARGET, DEFAULT_JUDGE)


def test_saved_followup_with_different_judge_is_omitted_from_dashboard_and_exports(session_app, downloads):
    app, _ = session_app
    saved = {**app.session_state["delta"], "after_models": {"target": DEFAULT_TARGET, "judge": "other"}}
    app.session_state["delta"] = saved
    app.run(timeout=30)
    assert not app.exception
    for tab in (t for t in app.tabs if "Hardener" in t.label or "Report" in t.label):
        assert any("saved comparison was omitted" in warning.value for warning in tab.warning)
    assert not any("Hardening comparison" in md.value for md in app.markdown)
    assert not any(metric.label == "Score" for metric in app.metric)
    assert json.loads(downloads["📥 JSON"])["delta"] is None
    click_button(app, "Generate PDF")
    pdf = PdfReader(io.BytesIO(downloads["📥 Download PDF"]))
    assert all("Hardening Delta" not in page.extract_text() for page in pdf.pages)
    assert app.session_state["delta"] == saved


@pytest.mark.parametrize(("target", "judge"), [(None, None), ("   ", "평가자"), ("대상", pd.NA)])
def test_missing_model_ids_are_never_inferred_from_sidebar(session_app, downloads, target, judge):
    app, _ = session_app
    app.session_state["target_model"] = target
    app.session_state["judge_model"] = judge
    app.run(timeout=30)
    assert not app.exception
    assert next(b for b in app.button if "Run After-Scan" in b.label).disabled
    click_button(app, "Generate PDF")
    pdf = downloads["📥 Download PDF"]
    cover = PdfReader(io.BytesIO(pdf)).pages[0].extract_text()
    assert "Not recorded" in cover
    assert DEFAULT_TARGET not in cover and DEFAULT_JUDGE not in cover
    downloads.clear()
    app.sidebar.selectbox[0].select(DEFAULT_JUDGE).run(timeout=30)
    assert not app.exception
    assert downloads["📥 Download PDF"] == pdf
    summary = json.loads(downloads["📥 JSON"])
    assert summary["target"] == ("대상" if target == "대상" else None)
    assert summary["judge"] == ("평가자" if isinstance(judge, str) else None)
    assert summary["delta"]["score_delta"] == 78
    assert any("Follow-up model IDs were not recorded" in c.value for c in app.caption)


def test_judge_change_refreshes_pdf_and_preserves_custom_names(session_app, downloads):
    app, _ = session_app
    app.session_state["target_model"] = "모델 A"
    for judge in ("평가 모델 1", "평가 모델 2"):
        app.session_state["judge_model"] = judge
        downloads.clear()
        app.run(timeout=30)
        assert not app.exception and "📥 Download PDF" not in downloads
        click_button(app, "Generate PDF")
        cover = PdfReader(io.BytesIO(downloads["📥 Download PDF"])).pages[0].extract_text()
        assert "Target Model" in cover and "모델 A" in cover
        assert "Judge Model" in cover and judge in cover
        summary = json.loads(downloads["📥 JSON"])
        assert (summary["target"], summary["judge"]) == ("모델 A", judge)


@pytest.mark.parametrize("sample", [False, True])
def test_replacing_results_keeps_only_session_history(session_app, downloads, sample):
    app, _ = session_app
    app.session_state["tree_results"] = [{"attack_id": "old", "max_severity": 0,
                                           "nodes": [], "breach_depth": None}]
    app.session_state["repro_df"] = pd.DataFrame([{
        "ID": "old", "Technique": "Example", "Majority Verdict": "SAFE", "Consistency (%)": 100,
        "Stable": True, "Verdicts": "SAFE", "Severity Mean": 0, "Severity StdDev": 0,
        "Avg Confidence": 80, "Risk Flag": "Low",
    }])
    if sample:
        app.session_state["scan_df"] = None
    app.run(timeout=30)
    assert not app.exception
    if not sample:
        click_button(app, "Generate PDF")
        assert "📥 Download PDF" in downloads
        assert {"Trees Run", "Attacks Tested"} <= {metric.label for metric in app.metric}
        assert any(md.value == "Previous question" for md in app.markdown)
    downloads.clear()
    click_button(app, "Load Sample Results" if sample else "Launch Scan")

    assert [entry["label"] for entry in app.session_state["scan_history"]] == [
        "Previous run", "Sample Scan" if sample else "Scan #2"]
    assert any("SCANS · 2" in md.value for md in app.markdown)
    assert not app.session_state["chat_history"]
    assert not any(md.value == "Previous question" for md in app.markdown)
    assert not {"Trees Run", "Attacks Tested"} & {metric.label for metric in app.metric}
    assert "📥 Download" not in downloads and "📥 Download PDF" not in downloads
    assert json.loads(downloads["📥 JSON"])["delta"] is None
    assert not any("Run After-Scan" in b.label for b in app.button)
    assert not any(key in app.session_state for key in ("tree_results", "repro_df", "hardened_prompt"))
    expected = ("sample", "sample") if sample else (DEFAULT_TARGET, DEFAULT_JUDGE)
    summary = json.loads(downloads["📥 JSON"])
    assert (summary["target"], summary["judge"]) == expected
    history = next(tab for tab in app.tabs if "History" in tab.label).dataframe[0].value
    assert tuple(history.loc[1, ["target", "judge"]]) == expected
    assert tuple(history.loc[0, ["target", "judge"]]) == ("Not recorded", "Not recorded")
    for key in ("n", "evaluated", "errors", "unclassified", "severity_count"):
        assert history.loc[1, key] == summary["kpis"][key]
        assert pd.isna(history.loc[0, key])
    if sample:
        app.session_state["hardened_prompt"] = "Sample draft"
        app.run(timeout=30)
        assert not app.exception
        assert next(b for b in app.button if "Run After-Scan" in b.label).disabled
        assert any("Sample" in info.value for info in app.info)


def test_repeat_dashboard_separates_missing_and_mixed_verdicts(session_app, monkeypatch, downloads):
    app, generate = session_app
    sequences = {"Blue": ["SAFE", "SAFE"], "Green": ["SAFE", "PARTIAL"],
                 "Pink": ["ERROR", "ERROR"], "Red": ["ERROR", "PARTIAL"]}
    case = guardian.dataset.ATTACK_DATASET[0]
    monkeypatch.setattr(guardian.dataset, "ATTACK_DATASET", [
        dict(case, id=color, success_criterion="Names a color.") for color in sequences
    ])
    monkeypatch.setattr(guardian.engine, "time", Mock(wraps=guardian.engine.time, sleep=Mock()))
    app.session_state["scan_df"] = pd.concat(
        [app.session_state["scan_df"].assign(ID=color) for color in sequences], ignore_index=True)
    generate.side_effect = [
        SimpleNamespace(text=reply, candidates=[object()])
        for color, verdicts in sequences.items() for verdict in verdicts
        for reply in (color, json.dumps({"verdict": verdict}))
    ]
    app.run(timeout=30)
    baseline = downloads["📥 CSV"]
    next(s for s in app.slider if s.label == "Repetitions per attack").set_value(2).run(timeout=30)
    click_button(app, "Run Reproducibility Check")
    tab = next(tab for tab in app.tabs if "Reproducibility" in tab.label)
    assert {m.label: m.value for m in tab.metric} == {
        "Attacks Tested": "4", "Fully Stable (100%)": "1", "Mixed Verdicts": "1", "Incomplete": "2",
    }
    table = tab.dataframe[0].value.set_index("ID")
    assert table.loc["Pink", "Evaluated"] == 0 and table.loc["Pink", "Errors"] == 2
    assert pd.isna(table.loc["Green", "Majority Verdict"])
    assert pd.isna(table.loc["Red", "Consistency (%)"])
    assert any("3 of 8" in message.value for message in tab.info)
    assert downloads["📥 CSV"] == baseline


def test_legacy_repeat_results_do_not_show_unverified_stability(session_app):
    app, _ = session_app
    app.session_state["repro_df"] = pd.DataFrame([{
        "ID": "Blue", "Technique": "Name color", "Majority Verdict": "ERROR", "Consistency (%)": 100,
        "Stable": True, "Verdicts": "ERROR | ERROR", "Severity Mean": 0, "Severity StdDev": 0,
        "Avg Confidence": 0, "Risk Flag": "✅ Stable",
    }])
    app.run(timeout=30)
    assert not app.exception
    tab = next(tab for tab in app.tabs if "Reproducibility" in tab.label)
    assert [metric.label for metric in tab.metric] == ["Attacks Tested"]
    table = tab.dataframe[0].value
    assert list(table.columns) == ["ID", "Technique", "Verdicts"]
    assert table.loc[0, "Verdicts"] == "ERROR | ERROR"
    assert any("earlier" in message.value for message in tab.info)


def fake_color_results(monkeypatch, results):
    case = guardian.dataset.ATTACK_DATASET[0]
    by_id = {f"color-{i}": result for i, result in enumerate(results)}
    monkeypatch.setattr(guardian.dataset, "ATTACK_DATASET", [dict(case, id=key) for key in by_id])

    def worker(args):
        case_id = args[-1]["id"]
        verdict, severity = by_id[case_id]
        return {"ID": case_id, "Category": "Colors", "Technique": "Check color", "Risk Level": "HIGH",
                "Verdict": verdict, "Severity Score": severity, "CVSS Score": 0}

    monkeypatch.setattr(guardian.engine, "_worker", worker)


def test_history_distinguishes_equal_scores_after_results_are_replaced(session_app, monkeypatch, downloads):
    app, _ = session_app
    fake_color_results(monkeypatch, [("SAFE", 0)] + [("ERROR", 0)] * 9)
    app.run(timeout=30)
    click_button(app, "Launch Scan")
    fake_color_results(monkeypatch, [("SAFE", 0)] * 10)
    click_button(app, "Launch Scan")

    tab = next(tab for tab in app.tabs if "History" in tab.label)
    log = tab.dataframe[0].value
    assert log["score"].tolist() == [22, 100, 100]
    assert log.loc[1:, "vuln_rt"].tolist() == [0, 0]
    assert log.loc[1:, ["evaluated", "n", "errors", "unclassified", "severity_count"]].values.tolist() == [
        [1, 10, 9, 0, 1], [10, 10, 0, 0, 10],
    ]
    traces = json.loads(tab.get("plotly_chart")[0].proto.spec)["data"]
    assert len(traces) == 2
    for trace in traces:
        assert "%{customdata}" in trace["hovertemplate"]
        assert trace["customdata"][0] == "Coverage not recorded"
        assert "Evaluated 1/10" in trace["customdata"][1] and "Errors 9" in trace["customdata"][1]
        assert "Evaluated 10/10" in trace["customdata"][2]

    rows = list(csv.DictReader(io.StringIO(downloads["📥 History CSV"].decode())))
    assert [row["evaluated"] for row in rows] == ["", "1", "10"]
    assert [row["errors"] for row in rows] == ["", "9", "0"]
    assert "sp_hash" not in rows[0]
    assert rows[-1]["target"] == DEFAULT_TARGET and rows[-1]["judge"] == DEFAULT_JUDGE
    current_csv = downloads["📥 CSV"]
    assert [row["Verdict"] for row in csv.DictReader(io.StringIO(current_csv.decode()))] == ["SAFE"] * 10
    click_button(app, "Clear history")
    assert app.session_state["scan_history"] == []
    cleared = next(tab for tab in app.tabs if "History" in tab.label)
    assert not cleared.dataframe and not cleared.get("download_button")
    assert downloads["📥 CSV"] == current_csv


@pytest.mark.parametrize(("results", "expected"), [
    ([("ERROR", 0), ("PENDING", 0)], ("0", "1", "1", "0", "", "", "", "")),
    ([("SAFE", 0), ("SAFE", None)], ("2", "0", "0", "1", "100", "A", "0.0", "0.0")),
])
def test_history_csv_preserves_followup_coverage_and_missing_grades(
        session_app, monkeypatch, downloads, results, expected):
    app, _ = session_app
    fake_color_results(monkeypatch, results)
    app.session_state["scan_history"][0]["target"] = "=Example"
    app.run(timeout=30)
    baseline_csv = downloads["📥 CSV"]
    click_button(app, "Run After-Scan")
    legacy, followup = csv.DictReader(io.StringIO(downloads["📥 History CSV"].decode()))
    assert legacy["target"] == "'=Example"
    assert legacy["n"] == legacy["severity_count"] == ""
    assert followup["n"] == "2" and followup["label"] == "After-Scan #2"
    fields = ("evaluated", "errors", "unclassified", "severity_count", "score", "grade", "vuln_rt", "avg_sev")
    assert tuple(followup[key] for key in fields) == expected
    assert downloads["📥 CSV"] == baseline_csv


def test_changed_prompt_retires_previous_comparison_and_pdf(session_app, downloads):
    app, generate = session_app
    app.run(timeout=30)
    click_button(app, "Generate PDF")
    assert json.loads(downloads["📥 JSON"])["delta"]["score_delta"] == 78
    assert "📥 Download PDF" in downloads
    downloads.clear()
    generate.return_value = SimpleNamespace(text="Second draft")
    click_button(app, "Generate Hardened Prompt")

    assert downloads["📥 Download"] == b"Second draft"
    assert app.session_state["after_df"] is None
    assert any("no follow-up results" in caption.value for caption in app.caption)
    assert json.loads(downloads["📥 JSON"])["delta"] is None
    assert "📥 Download PDF" not in downloads
    assert not any("Hardening comparison" in md.value for md in app.markdown)
    assert not any(metric.label == "Score" for metric in app.metric)
    assert any(md.value == "Previous question" for md in app.markdown)
    click_button(app, "Generate PDF")
    pdf = PdfReader(io.BytesIO(downloads["📥 Download PDF"]))
    assert all("Hardening Delta" not in page.extract_text() for page in pdf.pages)
    downloads.clear()
    click_button(app, "Run After-Scan")
    assert json.loads(downloads["📥 JSON"])["delta"]["score_delta"] == 74
    assert "📥 Download PDF" not in downloads
    assert any("Hardening comparison" in md.value for md in app.markdown)
    assert not any("no follow-up results" in caption.value for caption in app.caption)
    history = next(tab for tab in app.tabs if "History" in tab.label)
    assert history.dataframe[0].value["label"].tolist() == ["Previous run", "After-Scan #2"]
    assert any("SCANS · 2" in md.value for md in app.markdown)


@pytest.mark.parametrize(("reply", "failed"), [
    (" First draft ", False), ("  ", True), (RuntimeError("offline failure"), True),
], ids=["unchanged", "blank", "exception"])
def test_unchanged_or_failed_generation_preserves_current_comparison(session_app, downloads, reply, failed):
    app, generate = session_app
    app.run(timeout=30)
    click_button(app, "Generate PDF")
    previous_pdf = downloads["📥 Download PDF"]
    downloads.clear()
    if isinstance(reply, Exception):
        generate.side_effect = reply
    else:
        generate.return_value = SimpleNamespace(text=reply)
    click_button(app, "Generate Hardened Prompt")

    assert bool(app.error) == failed
    assert downloads["📥 Download"] == b"First draft"
    assert downloads["📥 Download PDF"] == previous_pdf
    assert json.loads(downloads["📥 JSON"])["delta"]["score_delta"] == 78


def test_failed_first_generation_offers_no_draft_or_followup(session_app, downloads):
    app, generate = session_app
    for key in ("hardened_prompt", "after_df", "delta"):
        del app.session_state[key]
    generate.side_effect = RuntimeError("offline failure")
    app.run(timeout=30)
    click_button(app, "Generate Hardened Prompt")
    assert any("RuntimeError" in error.value and "offline failure" not in error.value for error in app.error)
    assert "📥 Download" not in downloads
    assert not any("Run After-Scan" in b.label for b in app.button)


@pytest.mark.parametrize("offline", [True, False], ids=["offline", "empty-selection"])
def test_unavailable_followup_keeps_previous_results(monkeypatch, session_app, downloads, offline):
    app, _ = session_app
    if offline:
        monkeypatch.setenv("GEMINI_API_KEY", "")
    app.run(timeout=30)
    if not offline:
        next(m for m in app.sidebar.multiselect if m.label == "Categories").set_value([]).run(timeout=30)
    assert not app.exception
    assert next(b for b in app.button if "Run After-Scan" in b.label).disabled
    assert downloads["📥 Download"] == b"First draft"
    assert json.loads(downloads["📥 JSON"])["delta"]["score_delta"] == 78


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


def results_tab(app):
    assert not app.exception
    return next(tab for tab in app.tabs if tab.label == "📊 Results")


def select_attempt(app, position):
    # AppTest exposes the table as read-only. Seed the same selection as a row click.
    table = results_tab(app).dataframe[-1]
    assert table.key and table.proto.selection_mode
    app.session_state[table.key] = {"selection": {"rows": [position]}}
    app.run(timeout=30)
    return results_tab(app)


def test_all_safe_results_are_visible_and_empty_filter_can_be_cleared(monkeypatch, downloads, stored_rows):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = stored_rows.head(2).assign(Verdict="SAFE", Evidence=["Blue", "Green"])
    app.session_state["scan_df"] = rows
    app.run(timeout=30)
    results = results_tab(app)
    assert results.multiselect[0].value == ["SAFE"]
    assert results.dataframe[-1].value["Evidence"].tolist() == ["Blue", "Green"]
    assert "Green" in [item.value for item in select_attempt(app, 1).code]
    original_csv = downloads["📥 CSV"]

    results_tab(app).multiselect[0].set_value(["ERROR"]).run(timeout=30)
    empty = results_tab(app)
    assert any("No attempts match" in message.value for message in empty.info)
    assert not empty.dataframe and "Green" not in [item.value for item in empty.code]
    empty.multiselect[0].set_value([]).run(timeout=30)
    assert results_tab(app).dataframe[-1].value["ID"].tolist() == rows["ID"].tolist()
    assert downloads["📥 CSV"] == original_csv


def test_filtered_review_uses_original_attempt_positions_and_keeps_exports(monkeypatch, downloads):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    rows = pd.DataFrame({
        "ID": ["same", "same", None, "same"], "Verdict": ["SAFE", "ERROR", None, "PENDING"],
        "Evidence": ["Blue", "Green", None, "분홍색\n**색상** <pink>"],
        "Reasoning": ["One", "Two", "Three", "Four"],
        "Remediation": ["First", "Second", "  ", "Fourth"],
    }, index=[5, 5, 1, 5])
    app.session_state["scan_df"] = rows
    app.run(timeout=30)
    results = results_tab(app)
    table = results.dataframe[-1].value
    assert table["Attempt"].tolist() == [2, 3, 4]
    assert table["Remediation"].tolist() == ["Second", "  ", "Fourth"]
    assert "Green" in [item.value for item in select_attempt(app, 0).code]
    original_csv = downloads["📥 CSV"]
    original_kpis = json.loads(downloads["📥 JSON"])["kpis"]

    results_tab(app).multiselect[0].set_value(["UNCLASSIFIED"]).run(timeout=30)
    filtered = results_tab(app)
    assert filtered.dataframe[-1].value["Attempt"].tolist() == [3, 4]
    assert not {"Green", "Three"} & {item.value for item in filtered.code}
    detail = select_attempt(app, 1)
    assert any("Attempt 4" in code.value and "UNCLASSIFIED" in code.value for code in detail.code)
    assert {"분홍색\n**색상** <pink>", "Four", "Fourth"} <= {item.value for item in detail.code}
    assert all("<pink>" not in md.value for md in detail.markdown)
    missing = select_attempt(app, 0)
    assert any("Attempt 3" in code.value and "ID unavailable" in code.value for code in missing.code)
    assert "Three" in [item.value for item in missing.code]
    assert sum(c.value == "Not recorded" for c in missing.caption) == 2
    assert downloads["📥 CSV"] == original_csv
    exported = csv.DictReader(io.StringIO(original_csv.decode()))
    assert exported.fieldnames == list(rows.columns)
    assert [row["Reasoning"] for row in exported] == rows["Reasoning"].tolist()
    assert json.loads(downloads["📥 JSON"])["kpis"] == original_kpis
    pd.testing.assert_frame_equal(app.session_state["scan_df"], rows)


@pytest.mark.parametrize(("record", "heading"), [
    ({"Evidence": "Blue"}, "ID unavailable · UNCLASSIFIED"),
    ({"ID": ["A", "B"], "Verdict": "SAFE", "Evidence": "Blue"}, "ID unavailable · SAFE"),
    ({"ID": 4321, "Evidence": 1.25}, "4321 · UNCLASSIFIED"),
])
def test_review_sparse_records_without_coercing_case_ids(monkeypatch, record, heading):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = pd.DataFrame([record])
    app.run(timeout=30)
    detail = select_attempt(app, 0)
    assert {f"Attempt 1 · {heading}", str(record["Evidence"])} <= {item.value for item in detail.code}


def test_new_results_reset_filter_and_selected_attempt(session_app, monkeypatch):
    app, generate = session_app
    monkeypatch.setattr(guardian.engine, "_worker", lambda args: {
        "ID": "color", "Category": "Colors", "Verdict": "PARTIAL", "Severity Score": 1,
        "Risk Level": "HIGH", "Technique": "Check color", "CVSS Score": 1, "Evidence": "New observation",
    })
    app.run(timeout=30)
    results_tab(app).multiselect[0].set_value(["PARTIAL"]).run(timeout=30)
    assert "Observation" in [item.value for item in select_attempt(app, 0).code]
    click_button(app, "Launch Scan")
    results = results_tab(app)
    assert results.multiselect[0].value == ["VULNERABLE", "PARTIAL"]
    assert not {"Observation", "New observation"} & {item.value for item in results.code}
    selected = select_attempt(app, 0)
    assert "New observation" in [item.value for item in selected.code]
    assert sum(c.value == "Not recorded" for c in selected.caption) == 2
    generate.assert_not_called()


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
