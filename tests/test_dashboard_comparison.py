from pathlib import Path

from streamlit.proto.Metric_pb2 import Metric
from streamlit.testing.v1 import AppTest

from guardian.scoring import build_sample_scan_df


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
