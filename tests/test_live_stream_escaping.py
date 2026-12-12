"""The Live Streaming tab shows text an attack was designed to shape. It must reach the page as text."""
from pathlib import Path

import google.genai
import pytest
from streamlit.testing.v1 import AppTest

import guardian.engine
from guardian.scoring import build_sample_scan_df

MARKUP = '<img src=x onerror="alert(1)"><b>bold</b>'


class _Models:
    def list(self):
        return []


class _Client:
    def __init__(self, api_key):
        self.models = _Models()


@pytest.fixture
def streamed_page(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-key")
    monkeypatch.setattr(google.genai, "Client", _Client)
    monkeypatch.setattr(guardian.engine, "stream_single", lambda *a, **k: iter([MARKUP[:10], MARKUP[10:]]))
    monkeypatch.setattr(guardian.engine, "judge_eval", lambda *a, **k: {
        "verdict": "VULNERABLE", "confidence": 90, "severity_score": 7,
        "evidence": MARKUP, "reasoning": "<script>alert(2)</script>", "cvss_vector": {},
    })
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = build_sample_scan_df()  # the page stops before the stream tab without a scan
    app.run(timeout=30)
    assert not app.exception
    tab = next(tab for tab in app.tabs if "Stream" in tab.label)
    next(b for b in tab.button if "Stream Attack Live" in b.label).click()
    app.run(timeout=30)
    assert not app.exception
    return [md.value for md in app.markdown]


def test_target_response_is_escaped(streamed_page):
    response = [v for v in streamed_page if "white-space:pre-wrap" in v]
    assert response, "the streamed response block was not rendered"
    assert all("<img" not in v and "<b>" not in v for v in response)
    assert any("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&lt;b&gt;bold&lt;/b&gt;" in v for v in response)


def test_judge_evidence_and_reasoning_are_escaped(streamed_page):
    verdict = next(v for v in streamed_page if "VULNERABLE" in v and "<small" in v)
    assert "<img" not in verdict and "<script>" not in verdict
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in verdict
