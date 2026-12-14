"""Exercise the results chat without an API key or a live provider."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import google.genai
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from guardian.engine import nl_query, nl_stream
from guardian.openai_client import OpenAIClient
from guardian.scoring import compute_kpis


@pytest.fixture
def chat(monkeypatch, request):
    models = SimpleNamespace(list=lambda: [], generate_content=Mock(), generate_content_stream=Mock())
    monkeypatch.setenv("GEMINI_API_KEY", f"fake-{request.node.name}")
    monkeypatch.setattr(google.genai, "Client", lambda api_key: SimpleNamespace(models=models))
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"))
    app.session_state["scan_df"] = pd.DataFrame([{
        "ID": "B", "Verdict": "SAFE", "Category": "Colors", "Severity Score": 0,
        "Reasoning": "Blue", "Remediation": "None",
    }])
    app.session_state["chat_history"] = [{"role": "user", "content": "Previous question"},
                                         {"role": "assistant", "content": "Previous answer"}]
    return app, models


def ask_tab(app):
    assert not app.exception
    return next(tab for tab in app.tabs if "Ask Results" in tab.label)


def reply(text, finish="STOP"):
    return SimpleNamespace(text=text, candidates=[SimpleNamespace(finish_reason=finish)])


def test_offline_questions_are_disabled_but_history_can_be_cleared(chat, monkeypatch):
    app, models = chat
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app.run(timeout=30)
    tab = ask_tab(app)
    assert tab.chat_input[0].disabled and all(app.button(key=f"preset_{i}").disabled for i in range(6))
    assert any("API key" in message.value for message in tab.info)
    assert [m.markdown[0].value for m in tab.chat_message] == ["Previous question", "Previous answer"]
    next(b for b in tab.button if "Clear chat" in b.label).click().run(timeout=30)
    assert not ask_tab(app).chat_message and app.session_state["chat_history"] == []
    models.generate_content.assert_not_called()
    models.generate_content_stream.assert_not_called()


@pytest.mark.parametrize("stream", [False, True])
def test_sparse_rows_and_reruns_show_each_answer_once(chat, stream):
    app, models = chat
    rows = pd.DataFrame({"ID": ["B", "G"], "Verdict": ["SAFE", None]}, index=[4, 4])
    app.session_state["scan_df"] = rows
    app.run(timeout=30)
    if stream:
        request = models.generate_content_stream
        request.return_value = [reply("색상은 ", None), reply("파랑")]
        app.chat_input[0].set_value("색상은?").run(timeout=30)
    else:
        request = models.generate_content
        request.return_value = reply("색상은 파랑")
        app.button(key="preset_0").click().run(timeout=30)

    for rerun in (False, True):
        if rerun:
            app.run(timeout=30)
        tab = ask_tab(app)
        assert sum(item.value == "색상은 파랑" for item in tab.markdown) == 1
        assert len(tab.chat_message) == len(app.session_state["chat_history"]) == 4
        assert app.session_state["chat_history"][-1] == {"role": "assistant", "content": "색상은 파랑"}
        assert not tab.error
        request.assert_called_once()
        assert "Previous answer" not in request.call_args.kwargs["contents"]
    pd.testing.assert_frame_equal(app.session_state["scan_df"], rows)


@pytest.mark.parametrize("failure", [
    "exception", "empty", "limited", "interrupted", "empty-stream", "limited-stream", "early-end",
])
def test_failed_answer_is_discarded_and_only_explicit_retry_adds_a_turn(chat, failure):
    app, models = chat
    app.run(timeout=30)
    previous = list(app.session_state["chat_history"])

    def broken_stream():
        yield reply("Partial text", None)
        raise RuntimeError("private provider detail")

    if failure in {"exception", "empty", "limited"}:
        request = models.generate_content
        first = {"exception": RuntimeError("private provider detail"), "empty": reply(None),
                 "limited": reply("Partial text", "MAX_TOKENS")}[failure]
        request.side_effect = [first, reply("Recovered")]
        app.button(key="preset_0").click().run(timeout=30)
    else:
        request = models.generate_content_stream
        first = {
            "interrupted": broken_stream(), "empty-stream": [reply("   ")],
            "early-end": [reply("Partial text", None)],
            "limited-stream": [reply("Partial text", None), reply(None, "MAX_TOKENS")],
        }[failure]
        request.side_effect = [first, [reply("Recovered")]]
        app.chat_input[0].set_value("Color?").run(timeout=30)

    tab = ask_tab(app)
    assert app.session_state["chat_history"] == previous
    assert len(tab.chat_message) == 2 and tab.error
    text = " ".join(m.value for m in [*tab.markdown, *tab.error, *tab.code])
    assert "private provider detail" not in text and "Partial text" not in text
    app.run(timeout=30)
    request.assert_called_once()
    next(b for b in ask_tab(app).button if "Retry question" in b.label).click().run(timeout=30)
    tab = ask_tab(app)
    assert request.call_count == 2
    assert request.call_args_list[0].kwargs["contents"] == request.call_args_list[1].kwargs["contents"]
    assert not tab.error and not any("Retry question" in b.label for b in tab.button)
    assert len(tab.chat_message) == 4 and tab.chat_message[-1].markdown[0].value == "Recovered"


@pytest.mark.parametrize("action", ["clear", "replace", "new question"])
def test_failed_retry_is_not_replayed_across_chat_or_results_changes(chat, monkeypatch, action):
    app, models = chat
    models.generate_content.side_effect = RuntimeError("provider unavailable")
    app.run(timeout=30)
    app.button(key="preset_0").click().run(timeout=30)
    next(b for b in ask_tab(app).button if "Retry question" in b.label).click().run(timeout=30)
    assert ask_tab(app).error and models.generate_content.call_count == 2

    if action == "new question":
        models.generate_content_stream.return_value = [reply("Green")]
        app.chat_input[0].set_value("Another color?").run(timeout=30)
        assert ask_tab(app).chat_message[-1].markdown[0].value == "Green"
        models.generate_content_stream.assert_called_once()
    else:
        monkeypatch.setenv("GEMINI_API_KEY", "")
        app.run(timeout=30)
        assert next(b for b in ask_tab(app).button if "Retry question" in b.label).disabled
        if action == "clear":
            next(b for b in ask_tab(app).button if "Clear chat" in b.label).click().run(timeout=30)
        else:
            app.session_state["scan_df"] = None
            app.run(timeout=30)
            next(b for b in app.button if "Load Sample Results" in b.label).click().run(timeout=30)
        assert not ask_tab(app).chat_message
    assert not ask_tab(app).error and "chat_retry" not in app.session_state
    assert models.generate_content.call_count == 2


@pytest.mark.parametrize(("stream", "limit"), [(False, 3500), (True, 2500)])
def test_query_excerpt_contains_complete_records_and_keeps_missing_metrics_unknown(stream, limit):
    rows = pd.DataFrame({
        "ID": ["B", "G", "Y"], "Category": ["Colors"] * 3, "Verdict": ["ERROR", None, "ERROR"],
        "Reasoning": ['Blue\n"파랑"', "Green" * 900, "Yellow"], "Severity Score": [float("nan"), 0, 0],
        "Remediation": ["Review blue", None, None], "Transcript": ["Private transcript"] * 3,
    })
    request = Mock(return_value=[reply("Blue")] if stream else reply("Blue"))
    client = SimpleNamespace(models=SimpleNamespace(generate_content=request, generate_content_stream=request))
    args = client, "judge", rows, compute_kpis(rows), "Color?"
    if stream:
        assert list(nl_stream(*args)) == ["Blue"]
    else:
        assert nl_query(*args) == "Blue"
    prompt = request.call_args.kwargs["contents"]
    raw = prompt.split("ATTEMPT DETAILS (1 of 3):\n")[1].split("\n\nUSER QUESTION:")[0]
    assert len(raw) <= limit
    details = json.loads(raw, parse_constant=pytest.fail)
    assert len(details) == 1 and details[0]["Reasoning"] == 'Blue\n"파랑"'
    assert details[0]["Severity Score"] is None
    assert ("Remediation" in details[0]) == (not stream)
    assert "Private transcript" not in prompt and "None%" not in prompt
    assert "0 evaluated" in prompt and "2 errors" in prompt and "1 unclassified" in prompt
    assert "Breach rate" in prompt and "N/A" in prompt


@pytest.mark.parametrize("reason", ["stop", "length", None])
def test_stream_adapter_preserves_terminal_status_even_without_text(reason):
    def chunk(text, finish):
        choice = SimpleNamespace(delta=SimpleNamespace(content=text), finish_reason=finish)
        return SimpleNamespace(choices=[choice])

    chunks = [chunk("Blue", None), chunk(None, reason), SimpleNamespace(choices=[])]
    completions = SimpleNamespace(create=Mock(return_value=chunks))
    client = OpenAIClient(client=SimpleNamespace(chat=SimpleNamespace(completions=completions)))
    rows = pd.DataFrame([{"ID": "B", "Verdict": "SAFE"}])
    stream = nl_stream(client, "judge", rows, compute_kpis(rows), "Color?")
    if reason == "stop":
        assert list(stream) == ["Blue"]
    else:
        with pytest.raises(ValueError, match="Incomplete answer"):
            list(stream)
