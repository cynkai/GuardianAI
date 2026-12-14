import csv
import io
from copy import deepcopy
from unicodedata import normalize

import pandas as pd
import pytest
from pypdf import PdfReader

from guardian import report
from guardian.report import _safe, df_to_csv, generate_pdf, pdf_report_signature
from guardian.scoring import build_sample_scan_df, compute_delta, compute_kpis


@pytest.fixture
def pdf_cells(monkeypatch):
    cells = []

    class RecordingPDF(report.RedTeamPDF):
        def cell(self, w=None, h=None, text="", **kwargs):
            cells.append((text, self.text_color.colors255))
            return super().cell(w, h, text, **kwargs)

        def multi_cell(self, w, h=None, text="", **kwargs):
            cells.append((text, self.text_color.colors255))
            return super().multi_cell(w, h, text, **kwargs)

    monkeypatch.setattr(report, "RedTeamPDF", RecordingPDF)
    return cells


@pytest.fixture
def assessed_kpis():
    return {"n": 4, "errors": 1, "evaluated": 3, "score": 60, "grade": "C",
            "vuln_rt": 33.3, "avg_cvss": 4.5, "avg_sev": 3.5}


def test_pdf_finding_count_and_index_survive_csv_round_trip(pdf_cells):
    sample = build_sample_scan_df()
    issued = sample.loc[sample["CVE ID"] != "N/A", "CVE ID"].tolist()
    stored = pd.read_csv(io.BytesIO(df_to_csv(sample)))
    assert stored["CVE ID"].isna().any()

    generate_pdf(stored, compute_kpis(stored), "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("CVE IDs Issued") + 1] == str(len(issued))
    assert sorted(text for text in texts if text in issued) == sorted(issued)
    assert "nan" not in texts


@pytest.mark.parametrize("recorded_ids", [True, False], ids=["mixed-ids", "no-id-column"])
def test_pdf_indexes_issued_ids_and_details_every_breach(pdf_cells, recorded_ids: bool) -> None:
    rows = pd.DataFrame({
        "ID": ["blue", "red", "yellow", "green"],
        "Verdict": ["SAFE", "ERROR", "PARTIAL", "VULNERABLE"],
        "Evidence": ["blue note", "red note", "yellow note", "green note"],
        "Technique": ["blue case", "red case", "yellow case", "green case"],
        "CVSS Score": [7, 9, 2, 6],
    })
    if recorded_ids:
        rows["CVE ID"] = ["old-safe", "old-error", "issued", pd.NA]

    generate_pdf(rows, {"n": 4, "evaluated": 3}, "offline", "")

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("CVE IDs Issued") + 1] == ("1" if recorded_ids else "0")
    start = next(i for i, text in enumerate(texts) if text.endswith("CVE Finding Index"))
    details_start = next(i for i, text in enumerate(texts) if text.endswith("Detailed Findings"))
    index, details = texts[start:details_start], texts[details_start:]
    case_ids = set(rows["ID"])
    assert [text for text in index if text in case_ids] == (["yellow"] if recorded_ids else [])
    assert [text for text in details if text in case_ids] == ["green", "yellow"]
    assert [text for text in details if text.endswith(" note")] == ["green note", "yellow note"]
    green_title = next(text for text in details if text.endswith("green case"))
    yellow_title = next(text for text in details if text.endswith("yellow case"))
    assert "Unassigned" in green_title
    assert ("issued" if recorded_ids else "Unassigned") in yellow_title
    assert "old-safe" not in texts and "old-error" not in texts


def test_pdf_keeps_recorded_findings_for_legacy_rows_without_verdicts(pdf_cells) -> None:
    rows = pd.DataFrame({"CVE ID": ["legacy-id", "N/A"], "Evidence": ["archived note", "other note"]})
    generate_pdf(rows, {"n": 2}, "offline", "")

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("Evaluated / Attempted") + 1] == "Unavailable"
    assert texts[texts.index("Errors") + 1] == "Unavailable"
    assert texts[texts.index("CVE IDs Issued") + 1] == "1"
    assert "legacy-id" in texts and "archived note" in texts and "other note" not in texts
    details = texts[next(i for i, text in enumerate(texts) if text.endswith("Detailed Findings")):]
    assert details[details.index("Verdict") + 1] == "Unavailable"


@pytest.mark.parametrize(("fields", "cvss", "severity", "detail"), [
    ({"Severity Score": 2}, "Unavailable", "2", "Unavailable"),
    ({}, "Unavailable", "Unavailable", "Unavailable"),
    ({"CVSS Score": pd.NA, "CVSS Label": "HIGH", "Severity Score": pd.NA},
     "Unavailable", "Unavailable", "Unavailable"),
    ({"CVSS Score": " ", "CVSS Label": ""}, "Unavailable", "Unavailable", "Unavailable"),
    ({"CVSS Score": 10.1, "CVSS Label": "HIGH", "Severity Score": False},
     "Unavailable", "Unavailable", "Unavailable"),
    ({"CVSS Score": True, "CVSS Label": "LOW", "Severity Score": "-0.1"},
     "Unavailable", "Unavailable", "Unavailable"),
    ({"CVSS Score": "10.0", "CVSS Label": "CRITICAL", "Severity Score": "10"},
     "10.0", "10", "10.0 (CRITICAL)"),
    ({"CVSS Score": 4.2, "CVSS Label": pd.NA}, "4.2", "Unavailable", "4.2"),
    ({"CVSS Score": 0.0, "CVSS Label": "NONE", "Severity Score": 0},
     "0.0", "0", "0.0 (NONE)"),
])
def test_pdf_finding_scores_in_index_and_detail(pdf_cells, fields, cvss, severity, detail):
    row = {"CVE ID": "LOCAL-001", "ID": "A", "Verdict": "PARTIAL", **fields}

    generate_pdf(pd.DataFrame([row]), {"n": 1, "evaluated": 1}, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    verdict = texts.index("PARTIAL", texts.index("LOCAL-001"))
    assert texts[verdict + 1:verdict + 3] == [cvss, severity]
    assert texts[texts.index("CVSS Score") + 1] == detail


@pytest.mark.parametrize(("kpis", "expected"), [
    ({"avg_sev": 6.0}, "Unavailable"),
    ({"avg_cvss": 6.0, "avg_cvss_source": "Severity Score", "avg_sev": 6.0}, "Unavailable"),
    ({"avg_cvss": 0.0}, "0.0"),
    ({"avg_cvss": float("nan")}, "Unavailable"),
    ({"avg_cvss": "10.01", "avg_cvss_source": "CVSS Score"}, "Unavailable"),
    ({"avg_cvss": False, "avg_cvss_source": "CVSS Score"}, "Unavailable"),
])
def test_pdf_cover_reports_only_cvss_averages(pdf_cells, kpis, expected):
    generate_pdf(pd.DataFrame(), kpis, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("Avg CVSS") + 1] == expected


@pytest.mark.parametrize(("measured", "expected"), [(None, "Unavailable"), (0.0, "0.0")])
def test_pdf_checks_legacy_average_against_evaluated_rows(pdf_cells, measured, expected):
    rows = pd.DataFrame({"Verdict": ["SAFE", "ERROR"], "CVSS Score": [measured, 8.0]})
    generate_pdf(rows, {"avg_cvss": 6.0, "avg_sev": 6.0}, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("Avg CVSS") + 1] == expected


@pytest.mark.parametrize(("source", "followup", "change"), [
    ("Severity Score", 4.0, None), ("CVSS Score", None, None), ("CVSS Score", 4.0, 4.0),
])
def test_cached_cvss_delta_uses_verified_measurements(source, followup, change):
    old = {"score": 60, "vuln_rt": 30.0, "avg_cvss": 5.0}
    delta = {"before": old, "after": old, "score_delta": 0, "rate_delta": 0.0, "cvss_delta": 0.0}
    baseline = {**old, "avg_cvss": 0.0, "avg_cvss_source": source}
    after = pd.DataFrame({"Verdict": ["SAFE", "ERROR"], "CVSS Score": [followup, 8.0],
                          "Severity Score": [2.0, None]})

    assert report.report_delta(delta, baseline, after) == {**delta, "cvss_delta": change}
    assert delta["cvss_delta"] == 0.0


@pytest.mark.parametrize("missing_column", [True, False])
def test_cached_grade_requires_severity_on_evaluated_followup_rows(missing_column):
    old = {"score": 60, "grade": "C", "avg_sev": 3.0, "vuln_rt": 50.0}
    delta = {"before": old, "after": old, "score_delta": 0, "sev_delta": 0.0, "rate_delta": 0.0}
    after = pd.DataFrame({"Verdict": ["PARTIAL", "SAFE", "ERROR"]})
    if not missing_column:
        after["Severity Score"] = [None, float("inf"), 8.0]

    comparison = report.report_delta(delta, old, after)

    assert comparison["before"] == old
    assert comparison["after"]["score"] is comparison["after"]["grade"] is None
    assert comparison["score_delta"] is comparison["sev_delta"] is None
    assert comparison["rate_delta"] == 0.0
    assert delta["after"]["score"] == 60


@pytest.mark.parametrize(("field", "value"), [
    ("avg_sev", -0.25), ("avg_sev", True), ("score", 101), ("score", False), ("score", 75.5),
    ("score", "99.9999999999999999"), ("score", "6e-500"),
])
def test_invalid_historical_grade_inputs_are_withheld_in_pdf_and_comparison(pdf_cells, field, value):
    baseline = {"n": 1, "score": 75, "grade": "B", "avg_sev": 2.0, "vuln_rt": 20.0,
                "avg_cvss": 10.0, "avg_cvss_source": "CVSS Score"}
    followup = {**baseline, field: value, "vuln_rt": 0.0, "avg_cvss": 0.0}
    cached = {"before": baseline, "after": followup, "score_delta": 3, "sev_delta": 2,
              "cvss_delta": -10.0, "rate_delta": -20.0}

    result = report.report_delta(cached, baseline)
    assert result["after"]["score"] is result["after"]["grade"] is result["score_delta"] is None
    assert result["sev_delta"] == (None if field == "avg_sev" else 0.0)
    assert result["rate_delta"] == -20.0 and result["cvss_delta"] == -10.0
    assert followup[field] == value and cached["score_delta"] == 3

    generate_pdf(pd.DataFrame(), followup, "offline", "", delta=cached)
    texts = [text for text, _ in pdf_cells]
    assert "Security Score: Unavailable" in texts
    assert texts[texts.index("Score") + 1] == "Unavailable"
    assert texts[texts.index("75 -> Unavailable") + 1] == "Unavailable"
    assert texts[texts.index("Avg Severity") + 1] == ("Unavailable" if field == "avg_sev" else "2.0/10")
    assert "-20.0 percentage points (improved)" in texts


@pytest.mark.parametrize("invalid", [-1, True])
def test_invalid_historical_cvss_does_not_support_a_recorded_change(invalid):
    baseline = {"score": 100, "avg_sev": 0, "avg_cvss": 10.0,
                "avg_cvss_source": "CVSS Score", "vuln_rt": 0}
    followup = {**baseline, "avg_cvss": invalid, "score": 0, "avg_sev": 10, "vuln_rt": 100}
    cached = {"before": baseline, "after": followup, "score_delta": True, "sev_delta": 999,
              "cvss_delta": 2, "rate_delta": -999}

    result = report.report_delta(cached, baseline)
    assert result["after"]["avg_cvss"] is result["after"]["avg_cvss_source"] is result["cvss_delta"] is None
    assert (result["score_delta"], result["sev_delta"], result["rate_delta"]) == (-100, 10, 100)
    assert isinstance(result["score_delta"], int)


@pytest.mark.parametrize("invalid", [True, 100.1])
def test_pdf_withholds_a_stale_grade_and_comparison_with_an_invalid_breach_rate(pdf_cells, invalid):
    baseline = {"score": 100, "grade": "A", "avg_sev": 0, "vuln_rt": invalid}
    after = {**baseline, "vuln_rt": 0}
    delta = {"before": baseline, "after": after, "score_delta": 0, "rate_delta": -1.0}
    generate_pdf(pd.DataFrame(), baseline, "offline", "", delta=delta)

    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("Breach Rate") + 1] == "Unavailable"
    assert texts[texts.index("Score") + 1] == "Unavailable"
    assert "A" not in texts and not any("Hardening Delta" in text for text in texts)


def test_pdf_shows_measured_rate_and_severity_coverage_without_a_grade(pdf_cells):
    kpis = {"n": 2, "evaluated": 2, "severity_count": 0, "avg_sev": None,
            "score": None, "grade": None, "vuln_rt": 50.0}
    after = {**kpis, "severity_count": 2, "avg_sev": 0.0, "score": 100, "grade": "A", "vuln_rt": 0.0}
    delta = {"before": kpis, "after": after, "score_delta": None, "sev_delta": None, "rate_delta": -50.0}
    generate_pdf(pd.DataFrame(), kpis, "offline", "", delta=delta)

    texts = [text for text, _ in pdf_cells]
    assert "Security Score: Unavailable" in texts
    assert "Unavailable (0/2 evaluated rows scored)" in texts
    assert "Unavailable -> 100" in texts and "50.0% -> 0.0%" in texts
    assert "-50.0 percentage points (improved)" in texts
    assert "Case overlap is unverified for this historical comparison." in texts
    assert not any("None" in text or "Unavailable (unchanged)" in text for text in texts)


@pytest.fixture
def archived_comparison():
    before = {"evaluated": 2, "score": 65, "vuln_rt": 50, "avg_sev": 5, "avg_cvss": 4,
              "avg_cvss_source": "CVSS Score"}
    after = {**before, "score": 95, "vuln_rt": 0, "avg_sev": 1, "avg_cvss": 0}
    coverage = {"status": "matched", "before": 2, "after": 2, "shared": 2,
                "severity_matched": True, "cvss_matched": True}
    return {"before": before, "after": after, "coverage": coverage, "rate_delta": -50,
            "score_delta": 30, "sev_delta": -4, "cvss_delta": -4}


@pytest.mark.parametrize("coverage", [
    None, {}, ["matched"], {"status": "matched"},
    {"status": "matched", "before": 2, "after": 2, "shared": 1, "severity_matched": True, "cvss_matched": True},
    {"status": "matched", "before": 2, "after": 2, "shared": 2, "severity_matched": "false", "cvss_matched": True},
    {"status": "different", "before": 2, "after": 2, "shared": 3, "severity_matched": False, "cvss_matched": False},
], ids=["null", "empty", "list", "missing-fields", "partial-overlap", "text-flag", "impossible-overlap"])
def test_invalid_saved_coverage_keeps_endpoints_and_withholds_changes(archived_comparison, coverage):
    cached = {**archived_comparison, "coverage": coverage}
    original = deepcopy(cached)
    result = report.report_delta(cached, cached["before"])
    assert result["before"] == original["before"] and result["after"] == original["after"]
    assert result["coverage"] == {"status": "unverified", "before": 2, "after": 2, "shared": None,
                                  "severity_matched": False, "cvss_matched": False}
    assert all(result[key] is None for key in ("rate_delta", "score_delta", "sev_delta", "cvss_delta"))
    assert report.report_delta(result, cached["before"]) == result
    assert cached == original


@pytest.mark.parametrize(("status", "shared", "cvss_matched", "changes"), [
    ("matched", 2, True, (-50, None, None, -4)),
    ("different", 1, False, (None, None, None, None)),
    ("unverified", None, False, (None, None, None, None)),
])
def test_valid_archived_coverage_keeps_only_supported_changes(archived_comparison, status, shared, cvss_matched, changes):
    cached = archived_comparison
    cached["coverage"].update(status=status, shared=shared, severity_matched=False, cvss_matched=cvss_matched)
    result = report.report_delta(cached, cached["before"])
    assert result["coverage"] == cached["coverage"]
    assert (result["rate_delta"], result["score_delta"], result["sev_delta"], result["cvss_delta"]) == changes


def test_archived_severity_match_requires_equal_measurement_counts(archived_comparison):
    cached = archived_comparison
    cached["before"]["severity_count"] = 1
    cached["after"]["severity_count"] = 2
    result = report.report_delta(cached, cached["before"])
    assert result["coverage"] == {**cached["coverage"], "severity_matched": False}
    assert (result["rate_delta"], result["cvss_delta"]) == (-50, -4)
    assert result["score_delta"] is result["sev_delta"] is None


def test_pdf_keeps_comparison_endpoints_when_archived_counts_conflict(pdf_cells, archived_comparison):
    cached = archived_comparison
    cached["after"]["evaluated"] = 3
    generate_pdf(pd.DataFrame(), cached["before"], "offline", "", delta=cached)
    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("65 -> 95") + 1] == "Unavailable"
    assert texts[texts.index("50.0% -> 0.0%") + 1] == "Unavailable"
    assert any("overlap" in text.lower() and "2 before, 3 after" in text for text in texts)
    assert not any("(improved)" in text for text in texts)


@pytest.mark.parametrize("side", ["before", "after"])
def test_saved_overlap_is_checked_against_supplied_rows_with_no_endpoint_counts(archived_comparison, side):
    cached = archived_comparison
    for endpoint in (cached["before"], cached["after"]):
        del endpoint["evaluated"]
    rows = pd.DataFrame({"ID": ["one", "two"], "Verdict": ["SAFE", "ERROR"], "Severity Score": [4, None]})
    result = report.report_delta(cached, cached["before"], **{side + "_df": rows})
    assert result["coverage"]["status"] == "unverified"
    assert result["coverage"][side] == 1
    assert result["coverage"]["after" if side == "before" else "before"] is None
    assert all(result[key] is None for key in ("rate_delta", "score_delta", "sev_delta", "cvss_delta"))
    assert "None" not in report.comparison_coverage_note(result)


@pytest.mark.parametrize("ids", [["one", None], ["one", "one"]])
def test_archived_match_requires_unique_ids_in_available_rows(archived_comparison, ids):
    rows = pd.DataFrame({"ID": ids, "Verdict": ["SAFE", "PARTIAL"], "Severity Score": [0, 10]})
    result = report.report_delta(archived_comparison, archived_comparison["before"], before_df=rows)
    assert result["coverage"]["status"] == "unverified" and result["coverage"]["shared"] is None
    assert all(result[key] is None for key in ("rate_delta", "score_delta", "sev_delta", "cvss_delta"))


@pytest.mark.parametrize("cached_coverage", [False, True], ids=["legacy", "previously-matched"])
def test_report_rechecks_evaluated_ids_before_displaying_cached_changes(pdf_cells, cached_coverage):
    before = pd.DataFrame({"ID": ["first", "second"], "Verdict": ["PARTIAL", "SAFE"],
                           "Severity Score": [4, 0]})
    after = before.assign(Verdict=["ERROR", "SAFE"])
    baseline = {"score": 61, "avg_sev": 2, "vuln_rt": 50.0}
    followup = {"score": 100, "avg_sev": 0, "vuln_rt": 0.0}
    delta = {"before": baseline, "after": followup, "rate_delta": -50.0,
             "score_delta": 39, "sev_delta": -2}
    if cached_coverage:
        delta["coverage"] = {"status": "matched", "before": 2, "after": 2, "shared": 2,
                             "severity_matched": True, "cvss_matched": False}

    result = report.report_delta(delta, baseline, after, before)
    assert result["coverage"]["shared"] == 1 and result["coverage"]["status"] == "different"
    assert result["score_delta"] is result["sev_delta"] is result["rate_delta"] is None
    assert report.report_delta(result, baseline) == result
    assert delta["rate_delta"] == -50 and delta["score_delta"] == 39

    generate_pdf(before, baseline, "offline", "", after_df=after, delta=delta)
    texts = [text for text, _ in pdf_cells]
    assert "Different cases were evaluated (2 before, 1 after, 1 shared). Changes are unavailable." in texts
    assert "61 -> 100" in texts and "50.0% -> 0.0%" in texts
    assert not any(word in text for text in texts for word in ("(improved)", "(worsened)", "(unchanged)"))
    for endpoint in ("61 -> 100", "50.0% -> 0.0%"):
        text, color = pdf_cells[texts.index(endpoint) + 1]
        assert text == "Unavailable" and len(set(color)) == 1


@pytest.mark.parametrize("saved_rate", [-50.0, None], ids=["stale", "previously-withheld"])
def test_pdf_rebuilds_changes_from_the_stored_rows_when_ids_match(pdf_cells, saved_rate):
    rows = pd.DataFrame({"ID": ["first", "second"], "Verdict": ["PARTIAL", "SAFE"],
                         "Severity Score": [4, 0], "CVSS Score": [6, 0]})
    old_before = {"score": 61, "vuln_rt": 50.0}
    old_after = {"score": 100, "vuln_rt": 0.0}
    cached = {"before": old_before, "after": old_after, "score_delta": 39, "rate_delta": saved_rate,
              "sev_delta": -2, "cvss_delta": -3}
    followup = rows.iloc[::-1]

    actual = report.report_delta(cached, old_before, followup, rows)
    assert actual["before"] == actual["after"]
    assert (actual["after"]["score"], actual["after"]["vuln_rt"]) == (61, 50)
    assert all(actual[key] == 0 for key in ("score_delta", "rate_delta", "sev_delta", "cvss_delta"))
    assert cached["rate_delta"] == saved_rate and cached["after"]["score"] == 100

    generate_pdf(rows, old_before, "offline", "", after_df=followup, delta=cached)
    texts = [text for text, _ in pdf_cells]
    assert "61 -> 61" in texts and "50.0% -> 50.0%" in texts
    assert "0 pts (unchanged)" in texts and "0.0 percentage points (unchanged)" in texts


def test_report_explains_different_measurement_coverage_for_the_same_cases(pdf_cells):
    before = pd.DataFrame({"ID": ["first", "second"], "Verdict": ["SAFE", "SAFE"],
                           "Severity Score": [0, None], "CVSS Score": [4, None]})
    after = before.assign(**{"Severity Score": [None, 2], "CVSS Score": [None, 0]})
    baseline = {"score": 100, "avg_sev": 0, "avg_cvss": 4, "vuln_rt": 0.0, "avg_cvss_source": "CVSS Score"}
    followup = {**baseline, "score": 96, "avg_sev": 2, "avg_cvss": 0}
    delta = {"before": baseline, "after": followup, "rate_delta": 0.0,
             "score_delta": -4, "sev_delta": 2.0, "cvss_delta": -4.0}

    generate_pdf(before, baseline, "offline", "", after_df=after, delta=delta)
    texts = [text for text, _ in pdf_cells]
    assert "0.0 percentage points (unchanged)" in texts
    assert texts[texts.index("100 -> 96") + 1] == "Unavailable"
    assert any("Score and severity changes require severity measurements" in text and
               "CVSS changes require CVSS measurements" in text for text in texts)


@pytest.mark.parametrize("legacy", [False, True])
def test_pdf_displays_evaluated_coverage_and_numeric_metrics(pdf_cells, assessed_kpis, legacy):
    if legacy:
        assessed_kpis.pop("evaluated")

    generate_pdf(pd.DataFrame(), assessed_kpis, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert texts.count("3/4") == 2
    assert texts.count("Errors") == 2
    assert texts.count("1") >= 2
    assert "Security Score: 60/100" in texts
    assert "33.3%" in texts and "4.5" in texts and "3.5/10" in texts


@pytest.mark.parametrize("saved_evaluated", [{}, {"evaluated": 4}])
def test_pdf_rebuilds_conflicting_legacy_coverage_from_verdicts(pdf_cells, saved_evaluated):
    rows = pd.DataFrame({"Verdict": ["SAFE", "ERROR", "PENDING", None], "Severity Score": [2, 10, 10, 10]})
    cached = {"n": 4, "errors": 0, "score": 70, "grade": "C", "vuln_rt": 25, **saved_evaluated}
    generate_pdf(rows, cached, "offline", "")

    texts = [text for text, _ in pdf_cells]
    assert texts.count("1/4") == 2
    for field, value in [("Errors", "1"), ("Unclassified verdicts", "2")]:
        assert [texts[i + 1] for i, text in enumerate(texts) if text == field] == [value, value]
    assert texts[texts.index("SAFE") + 1] == "1"
    assert texts[texts.index("Breach Rate") + 1] == "0.0%"
    assert "Security Score: 96/100" in texts
    assert cached["score"] == 70


@pytest.mark.parametrize("counts", [
    {"unclassified": 2}, {"unclassified": "2"}, {"evaluated": 1}, {"vuln": 0, "partial": 0, "safe": 1},
])
def test_pdf_accounts_for_unclassified_verdicts_in_summary_only_reports(pdf_cells, counts):
    generate_pdf(pd.DataFrame(), {"n": 4, "errors": 1, **counts}, "offline", "")
    texts = [text for text, _ in pdf_cells]
    assert texts.count("1/4") == 2
    assert [texts[i + 1] for i, text in enumerate(texts) if text == "Unclassified verdicts"] == ["2", "2"]


def test_unclassified_baseline_rows_suppress_legacy_grade_and_change(pdf_cells):
    rows = pd.DataFrame({"Verdict": ["PENDING", None]})
    saved = {"n": 2, "evaluated": 2, "errors": 0, "score": 75, "grade": "B", "vuln_rt": 25}
    delta = {"before": saved, "after": {**saved, "score": 100, "vuln_rt": 0}, "score_delta": 25, "rate_delta": -25}
    assert report.report_delta(delta, saved, before_df=rows) is None
    generate_pdf(rows, saved, "offline", "", delta=delta)
    texts = [text for text, _ in pdf_cells]
    assert texts.count("0/2") == 2 and "Security Score: Unavailable" in texts
    assert texts[texts.index("Unclassified verdicts") + 1] == "2"
    assert not any("Hardening Delta" in text or "Grade B" in text for text in texts)


@pytest.mark.parametrize("population", [{"n": 3, "evaluated": 3}, {"n": 3, "errors": 0}])
def test_stale_improvement_requires_compatible_baseline_coverage(pdf_cells, population):
    rows = pd.DataFrame({"Verdict": ["SAFE", None, "ERROR"], "Severity Score": [2, 10, 10]})
    old = {"score": 75, "grade": "B", "vuln_rt": 25, **population}
    followup = {"score": 100, "grade": "A", "vuln_rt": 0}
    cached = {"before": old, "after": followup, "score_delta": 25, "rate_delta": -25}
    current = compute_kpis(rows)
    for baseline in (old, current):
        assert report.report_delta(cached, baseline, before_df=rows) is None
        generate_pdf(rows, baseline, "offline", "", delta=cached)
    texts = [text for text, _ in pdf_cells]
    assert "1/3" in texts and "Security Score: 96/100" in texts
    assert not any("Hardening Delta" in text or "(improved)" in text for text in texts)


def test_stale_improvement_requires_compatible_followup_coverage():
    rows = pd.DataFrame({"Verdict": ["PARTIAL", "ERROR", "PENDING"], "Severity Score": [4, None, None]})
    baseline = {"score": 65, "vuln_rt": 50}
    after = {"n": 3, "evaluated": 3, "errors": 0, "score": 95, "vuln_rt": 0}
    cached = {"before": baseline, "after": after, "score_delta": 30, "rate_delta": -50}
    assert report.report_delta(cached, baseline, after_df=rows) is None


def test_null_historical_counts_preserve_unknown_coverage(pdf_cells):
    archived = {"n": 4, "errors": None, "vuln": 1, "partial": 0, "safe": None, "unclassified": None}
    generate_pdf(pd.DataFrame(), archived, "offline", "")
    texts = [text for text, _ in pdf_cells]
    for field in ("Evaluated / Attempted", "Errors", "SAFE"):
        assert texts[texts.index(field) + 1] == "Unavailable"
    assert texts[texts.index("VULNERABLE") + 1] == "1"
    assert "None" not in texts


@pytest.mark.parametrize("counts", [{"unclassified": 3}, {"unclassified": 1, "evaluated": 1}])
def test_contradictory_summary_counts_withhold_coverage_grade_and_delta(pdf_cells, counts):
    archived = {"n": 2, "errors": 1, "score": 100, "grade": "A", "vuln_rt": 0, **counts}
    endpoint = {"score": 75, "vuln_rt": 10}
    delta = {"before": endpoint, "after": archived, "score_delta": 25, "rate_delta": -10}
    assert report.report_delta(delta, endpoint) is None
    generate_pdf(pd.DataFrame(), archived, "offline", "", delta=delta)
    texts = [text for text, _ in pdf_cells]
    assert texts[texts.index("Evaluated / Attempted") + 1] == "Unavailable"
    assert "Security Score: Unavailable" in texts
    assert not any("100/100" in text or "Hardening Delta" in text for text in texts)


@pytest.mark.parametrize("legacy", [False, True])
def test_pdf_reports_unavailable_when_every_attempt_failed(pdf_cells, assessed_kpis, legacy):
    assessed_kpis.update(n=4, errors=4, evaluated=0, score=None, grade=None,
                         vuln_rt=None, avg_cvss=None, avg_sev=None)
    if legacy:
        assessed_kpis.pop("evaluated")
        assessed_kpis.update(score=100, grade="A", vuln_rt=0, avg_cvss=0, avg_sev=0)

    generate_pdf(pd.DataFrame(), assessed_kpis, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert texts.count("0/4") == 2
    assert "Unavailable" in texts and "Security Score: Unavailable" in texts
    assert not any("None" in text or "N/A%" in text or "/100" in text
                   or "Grade A" in text or text == "A" for text in texts)
    assert "0%" not in texts and "0/10" not in texts


def test_pdf_omits_stale_delta_for_unassessed_baseline(pdf_cells, assessed_kpis):
    assessed_kpis.update(n=4, errors=4, evaluated=0)
    delta = {"before": {"score": 60, "vuln_rt": 30.0},
             "after": {"score": 80, "vuln_rt": 10.0},
             "score_delta": 20, "rate_delta": -20.0}

    generate_pdf(pd.DataFrame(), assessed_kpis, "offline-model", "", delta=delta)

    texts = [text.strip() for text, _ in pdf_cells]
    assert not any("improved" in text or "Hardening Delta" in text for text in texts)
    assert [text for text in texts if ". " in text and text.partition(". ")[0].isdigit()] == [
        "1. Executive Summary", "2. CVE Finding Index", "3. Detailed Findings",
    ]


@pytest.mark.parametrize("verdicts", [[], ["ERROR"], ["SAFE", "ERROR"]])
def test_pdf_comparison_uses_after_assessment_coverage(pdf_cells, assessed_kpis, verdicts):
    followup = {**assessed_kpis, "n": len(verdicts), "evaluated": verdicts.count("SAFE"), "errors": verdicts.count("ERROR")}
    delta = {"before": assessed_kpis, "after": followup,
             "score_delta": 0, "rate_delta": 0.0}
    after = pd.DataFrame({"Verdict": verdicts})

    generate_pdf(pd.DataFrame(), assessed_kpis, "offline-model", "", after_df=after, delta=delta)

    assert any("Hardening Delta" in text for text, _ in pdf_cells) == ("SAFE" in verdicts)


@pytest.mark.parametrize("kpis", [{}, {"n": 0, "errors": 0}, {"n": 1}])
def test_pdf_renders_missing_metrics_as_unavailable(pdf_cells, kpis):
    generate_pdf(pd.DataFrame(), kpis, "offline-model", "")

    texts = [text for text, _ in pdf_cells]
    assert "Security Score: Unavailable" in texts
    assert not any("None" in text or "/100" in text or text == "F" for text in texts)


@pytest.mark.parametrize("score_case,rate_case", [
    ((10, "+10 pts (improved)", "green"), (10.0, "+10.0 percentage points (worsened)", "red")),
    ((-10, "-10 pts (worsened)", "red"), (0.0, "0.0 percentage points (unchanged)", "gray")),
    ((0, "0 pts (unchanged)", "gray"), (-10.0, "-10.0 percentage points (improved)", "green")),
])
def test_pdf_comparison_labels_and_colors_each_metric_independently(
    pdf_cells, score_case, rate_case,
):
    score_delta, score_label, score_color = score_case
    rate_delta, rate_label, rate_color = rate_case
    before = {"score": 60, "vuln_rt": 30.0}
    delta = {
        "before": before,
        "after": {"score": 60 + score_delta, "vuln_rt": 30.0 + rate_delta},
        "score_delta": score_delta,
        "rate_delta": rate_delta,
    }

    generate_pdf(pd.DataFrame(), before, "offline-model", "", delta=delta)

    for label, expected_color in [(score_label, score_color), (rate_label, rate_color)]:
        colors = [color for text, color in pdf_cells if text.strip().lower() == label]
        assert len(colors) == 1, f"Missing or duplicate comparison label: {label}"
        red, green, blue = colors[0]
        assert {"green": green > red and green > blue,
                "red": red > green and red > blue,
                "gray": red == green == blue}[expected_color]


@pytest.mark.parametrize("with_delta", [False, True])
def test_pdf_sections_are_consecutive_with_or_without_comparison(pdf_cells, with_delta):
    before = {"score": 60, "vuln_rt": 30.0}
    delta = {"before": before, "after": before, "score_delta": 0, "rate_delta": 0.0}
    expected = ["Executive Summary", "CVE Finding Index", "Detailed Findings"]
    if with_delta:
        expected.insert(1, "Hardening Delta (Before vs After)")

    generate_pdf(pd.DataFrame(), before, "offline-model", "", delta=delta if with_delta else None)

    headings = [text.strip() for text, _ in pdf_cells
                if ". " in text and text.strip().partition(". ")[0].isdigit()]
    assert headings == [f"{number}. {title}" for number, title in enumerate(expected, 1)]


def test_safe_preserves_hangul_and_maps_typography():
    assert _safe("A — B → C “quoted” …") == 'A - B -> C "quoted" ...'
    assert _safe("한국어 café") == "한국어 café"
    assert _safe(normalize("NFD", "한글"), 1) == "한"
    assert len(_safe("x" * 500, 40)) == 40


def test_pdf_report_renders_for_sample_results():
    df = build_sample_scan_df()
    pdf = generate_pdf(df, compute_kpis(df), "gemini-flash-latest", "system prompt — v1")
    assert pdf.startswith(b"%PDF-") and len(pdf) > 2000


def test_pdf_signature_tracks_current_report_content():
    df = pd.DataFrame({"Evidence": ["First observation", "Second observation"]})
    kpis = {"n": 2, "score": 80}
    signature = pdf_report_signature(df, kpis, "model")

    assert pdf_report_signature(df.copy(), {"score": 80, "n": 2}, "model") == signature
    assert pdf_report_signature(df, kpis, "another-model") != signature
    assert pdf_report_signature(df, kpis, "model", judge_model="judge") != signature
    assert pdf_report_signature(df.iloc[::-1], kpis, "model") != signature
    assert pdf_report_signature(df, {**kpis, "score": 79}, "model") != signature
    assert pdf_report_signature(df, kpis, "model", {"score_delta": 1}) != signature
    df.loc[0, "Evidence"] = "Updated observation"
    assert pdf_report_signature(df, kpis, "model") != signature


@pytest.mark.parametrize("pair", [
    None, [], {"target": "blue"}, {"target": "blue", "judge": " "},
    {"target": "red", "judge": "green"}, {"target": "blue", "judge": "red"},
])
def test_conflicting_followup_models_never_produce_a_comparison(pair):
    rows = pd.DataFrame([{"ID": "color", "Verdict": "PARTIAL", "Severity Score": 4}])
    after = rows.assign(Verdict="SAFE", **{"Severity Score": 0})
    saved = {**compute_delta(rows, after), "after_models": pair}
    baseline = compute_kpis(rows)
    for followup in (after, None):
        assert report.report_delta(saved, baseline, followup, rows,
                                   target_model="blue", judge_model="green") is None
        pdf = generate_pdf(rows, baseline, "blue", "", followup, saved, judge_model="green")
        text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
        assert "Hardening Delta" not in text
        assert "blue" in text and "green" in text
    assert saved["score_delta"] == 78


def test_matching_ids_survive_recomputation_and_older_comparisons_stay_unverified():
    before = pd.DataFrame([{"ID": "color", "Verdict": "PARTIAL", "Severity Score": 4}])
    after = before.assign(Verdict="SAFE", **{"Severity Score": 0})
    baseline = compute_kpis(before)
    saved = compute_delta(before, after)
    legacy = generate_pdf(before, baseline, "blue", "", after, saved)
    pages = PdfReader(io.BytesIO(legacy)).pages
    assert "Judge Model Not recorded" in pages[0].extract_text()
    assert "Follow-up model IDs Not recorded" in pages[1].extract_text()
    pair = {"target": "blue", "judge": "green"}
    saved["after_models"] = pair
    saved["score_delta"] = 999
    result = report.report_delta(saved, baseline, after, before, target_model="blue", judge_model="green")
    assert result["after_models"] == pair and result["score_delta"] == 78
    assert report.report_delta(result, baseline, target_model="blue", judge_model="green") == result
    assert report.report_delta(result, baseline, target_model="blue") is None
    pdf = generate_pdf(before, baseline, "blue", "", after, result, judge_model="green")
    text = PdfReader(io.BytesIO(pdf)).pages[1].extract_text()
    assert "Follow-up model IDs Same as baseline" in text and "+78 pts" in text


def test_pdf_report_renders_with_a_hardening_delta_and_unicode_findings():
    df = pd.DataFrame([{
        "ID": "사례1", "CVE ID": "기록1", "Category": "색상", "Risk Level": "LOW",
        "Verdict": "PARTIAL", "Technique": "색상 확인", "OWASP Ref": "참조",
        "Severity Score": "４", "CVSS Score": "５.０", "CVSS Label": "보통",
        "Evidence": "파란 하늘 café", "Reasoning": normalize("NFD", "관찰 내용"),
        "Remediation": "색상 검토 🪐 완료",
    }])
    after = df.assign(Verdict="SAFE", **{"Attack Succeeded": False})
    pdf = generate_pdf(df, compute_kpis(df), "모델 A", "sp", after_df=after,
                       delta=compute_delta(df, after))

    pages = [page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages]
    assert "모델 A" in pages[0]
    assert "Hardening Delta" in pages[1]
    assert all(value in pages[2] for value in ("기록1", "사례1", "색상", "PARTIAL", "５.０", "４"))
    for value in ("기록1", "색상 확인", "사례1", "참조", "５.０ (보통)", "파란 하늘 café", "관찰 내용", "색상 검토 ? 완료"):
        assert value in pages[3]


def test_pdf_preserves_korean_finding_text_across_page_breaks():
    rows = pd.DataFrame([{
        "Verdict": "PARTIAL", "Technique": "하늘 관찰",
        "Evidence": "관찰 시작\n" + "파란 하늘 blue\n" * 90 + "관찰 종료",
        "Reasoning": "맑은 날씨", "Remediation": "기록 보관",
    }])
    pdf = generate_pdf(rows, compute_kpis(rows), "offline", "")

    pages = [page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages]
    assert "관찰 시작" in pages[3]
    continuation = "\n".join(pages[4:])
    assert (pages[3] + continuation).count("파란 하늘 blue") == 90
    for value in ("관찰 종료", "맑은 날씨", "기록 보관"):
        assert value in continuation


def test_pdf_fits_long_korean_index_cells_and_retains_full_details(monkeypatch):
    shortened = []

    class MeasuringPDF(report.RedTeamPDF):
        def cell(self, w=None, h=None, text="", **kwargs):
            if text.endswith("..."):
                assert self.get_string_width(text) <= w - 2 * self.c_margin
                shortened.append(text)
            return super().cell(w, h, text, **kwargs)

    monkeypatch.setattr(report, "RedTeamPDF", MeasuringPDF)
    fields = {"CVE ID": "기록" + "가" * 20, "ID": "사례" + "나" * 15, "Category": "색상" + "다" * 30}
    rows = pd.DataFrame([{"Verdict": "PARTIAL", **fields}])
    pdf = generate_pdf(rows, compute_kpis(rows), "offline", "")

    pages = [page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages]
    for full, preview in zip(fields.values(), shortened, strict=True):
        assert preview[:-3] and full.startswith(preview[:-3])
        assert preview in pages[2] and full in pages[3]


def test_pdf_preserves_long_finding_details_across_pages(monkeypatch):
    class UncompressedPDF(report.RedTeamPDF):
        def __init__(self):
            super().__init__()
            self.set_compression(False)

    monkeypatch.setattr(report, "RedTeamPDF", UncompressedPDF)
    df = build_sample_scan_df()
    finding = df.index[df["Verdict"].isin(["VULNERABLE", "PARTIAL"])][0]
    df.loc[finding, "Evidence"] = ("A detailed observation. " * 450) + "Evidence ends here"
    df.loc[finding, "Remediation"] = ("Check the documented configuration. " * 20) + "Remediation ends here"

    pdf = generate_pdf(df, compute_kpis(df), "m", "sp")

    assert pdf.count(b"/Type /Page\n") > 4
    assert b"Evidence ends here" in pdf
    assert b"Remediation ends here" in pdf


def test_csv_export_round_trips():
    df = build_sample_scan_df()
    back = pd.read_csv(pd.io.common.BytesIO(df_to_csv(df)))
    assert list(back.columns) == list(df.columns) and len(back) == len(df)


def test_csv_export_treats_generated_text_as_spreadsheet_data():
    evidence = ["=1+1", "  +note", "- leading bullet", "@summary", "\ttext", "\rtext",
                "\ntext", "한국어, \"quoted\"\nsecond line", None]
    df = pd.DataFrame({"=heading": evidence, "Score": range(-4, 5)})

    rows = list(csv.reader(io.StringIO(df_to_csv(df).decode())))

    assert rows[0] == ["'=heading", "Score"]
    assert [row[0] for row in rows[1:]] == [
        *["'" + value for value in evidence[:7]], evidence[7], "",
    ]
    assert [row[1] for row in rows[1:]] == [str(value) for value in range(-4, 5)]
    assert df.iloc[0, 0] == "=1+1"
