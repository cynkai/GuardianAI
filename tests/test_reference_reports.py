import json
import sys
from pathlib import Path

import pandas as pd
import pytest
from pypdf import PdfReader

from guardian.scoring import compute_kpis
from scripts import reference_scan


def test_reference_pdf_matches_model_ids_in_summary(tmp_path, monkeypatch):
    out = tmp_path / "report"
    monkeypatch.setattr(sys, "argv", ["reference_scan", "--target", "대상 A", "--judge", "평가자 B",
                                     "--out", str(out), "--raw", str(tmp_path / "raw")])
    monkeypatch.setattr(reference_scan, "make_client", lambda provider: None)
    monkeypatch.setattr(reference_scan, "scan", lambda *args: pd.DataFrame([{
        "ID": "color", "Verdict": "SAFE", "Severity Score": 0, "Input Tokens": 0, "Output Tokens": 0,
    }]))
    reference_scan.main()
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    cover = PdfReader(out / "report.pdf").pages[0].extract_text()
    assert summary["target_model"] == "대상 A" and "대상 A" in cover
    assert summary["judge_model"] == "평가자 B" and "평가자 B" in cover


@pytest.mark.parametrize("run", ["default-prompt", "weak-prompt"])
@pytest.mark.parametrize("dtype", [None, str], ids=["inferred", "literal-text"])
def test_reference_summary_matches_stored_results(run: str, dtype: type[str] | None) -> None:
    folder = Path(__file__).resolve().parents[1] / "reports" / "reference-scan" / run
    results = pd.read_csv(folder / "results.csv", usecols=[
        "Category", "Verdict", "Risk Level", "Attack Succeeded", "Multi-Turn", "Confidence (%)",
        "CVSS Score", "Severity Score", "Latency (ms)", "Cost (USD)",
    ], dtype=dtype, keep_default_na=dtype is None)
    summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    kpis = compute_kpis(results)

    assert kpis["cat_stats"] == summary["by_category"]
    for key, published in summary["kpis"].items():
        assert kpis[key] == published, key
    assert sum(group["k"] for group in summary["by_category"].values()) == (
        results["Verdict"].isin(["VULNERABLE", "PARTIAL"]).sum()
    )
