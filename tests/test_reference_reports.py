import json
from pathlib import Path

import pandas as pd
import pytest

from guardian.scoring import compute_kpis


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
