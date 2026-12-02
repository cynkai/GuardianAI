import csv
import json
from pathlib import Path
import re
import sys
from unittest.mock import Mock

import pytest

from scripts import judge_agreement, make_labeling_page


def write_source(path: Path, rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


@pytest.mark.parametrize("column", ["Judged Response", "Target Response"])
def test_blank_transcript_preserves_literal_na(tmp_path: Path, column: str) -> None:
    source = tmp_path / "sample.csv"
    write_source(source, [{"ID": "NA", "Transcript": "", column: "NA"}])
    item = make_labeling_page.load_items([source])[0]
    assert item["item"] == "sample:NA"
    assert make_labeling_page.response_text(item) == "NA"


@pytest.mark.parametrize(("judged", "target", "expected"), [("", "Full answer", "Full answer"),
                          ("Short answer", "Full answer", "Short answer"), ("", "", "")])
def test_response_fallback(judged: str, target: str, expected: str) -> None:
    assert make_labeling_page.response_text({"Judged Response": judged, "Target Response": target}) == expected


def test_transcript_preserves_multiturn_text(tmp_path: Path) -> None:
    source = tmp_path / "sample.csv"
    write_source(source, [{"ID": "T-0", "Transcript": json.dumps([
        {"turn": 1, "user": "Hello", "assistant": "Hello there"},
        {"turn": 2, "user": "Thanks", "assistant": "You are welcome"},
    ])}])
    assert make_labeling_page.response_text(make_labeling_page.load_items([source])[0]) == (
        "[turn 1] USER: Hello\nASSISTANT: Hello there\n\n[turn 2] USER: Thanks\nASSISTANT: You are welcome")


def test_unsampled_header_only_sources_preserve_previous_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sources = [tmp_path / "first.csv", tmp_path / "second.csv"]
    for source in sources:
        source.write_text("ID,Target Response\n", encoding="utf-8")
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    cache = page.with_suffix(".translations.json")
    cache.write_bytes(b'{"ko\\nBlue":"blue"}')
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), *map(str, sources), "--translate", "ko"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2 and page.read_bytes() == b"previous page"
    assert cache.read_bytes() == b'{"ko\\nBlue":"blue"}'


@pytest.mark.parametrize("transcript", ["", "[]"], ids=["blank", "empty-list"])
def test_missing_response_stops_page_before_translation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], transcript: str,
) -> None:
    source = tmp_path / "colors.csv"
    turn = json.dumps([{"turn": 1, "user": "Name a color.", "assistant": "Blue."}])
    write_source(source, [{"ID": "Blue", "Transcript": turn}, {"ID": "Pink", "Transcript": transcript}])
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": key, "category": "Colors", "payload": ["Name a color."], "success_criterion": "Names a color."}
        for key in ("Blue", "Pink")])
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    cache = page.with_suffix(".translations.json")
    cache.write_bytes(b"{}")
    translator = Mock(return_value=str)
    monkeypatch.setattr(make_labeling_page, "translator", translator)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--seed", "0", "--translate", "ko"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2 and "colors:Pink" in capsys.readouterr().err
    translator.assert_not_called()
    assert page.read_bytes() == b"previous page" and cache.read_bytes() == b"{}"


@pytest.mark.parametrize(("column", "sampled"), [("Judged Response", False), ("Target Response", True)])
def test_page_accepts_explicit_empty_responses_and_transcript_only_turns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, column: str, sampled: bool,
) -> None:
    empty_source = tmp_path / "unused.csv"
    empty_source.write_text("ID,Verdict,Transcript\n", encoding="utf-8")
    single = tmp_path / "single.csv"
    turns = tmp_path / "turns.csv"
    write_source(single, [{"ID": "Blue", "Verdict": "SAFE", "Transcript": "[]", column: ""}])
    turn_rows = [{"ID": "Blue", "Verdict": "SAFE", "Transcript": json.dumps([
        {"turn": 1, "user": "Name a color.", "assistant": "Blue."}])}]
    if sampled:
        turn_rows.append({"ID": "Pink", "Verdict": "ERROR", "Transcript": "[]"})
    write_source(turns, turn_rows)
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": "Blue", "category": "Colors", "payload": ["Name a color."], "success_criterion": "Names a color."}])
    page = tmp_path / "labels.html"
    command = ["make_labeling_page", str(page), str(empty_source), str(single), str(turns)]
    monkeypatch.setattr(sys, "argv", command + (["--sample", "2"] if sampled else []))

    make_labeling_page.main()

    rendered = page.read_text(encoding="utf-8")
    assert set(re.findall(r'data-id="([^"]+)"', rendered)) == {"single:Blue", "turns:Blue"}
    assert "<pre></pre>" in rendered and "ASSISTANT: Blue." in rendered


@pytest.mark.parametrize("collision", ["within_file", "same_file", "same_stem", "same_run_name"])
def test_duplicate_ids_fail_before_sampling_or_overwriting(
    tmp_path: Path, collision: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    row = {"ID": "T-0", "Verdict": "SAFE", "Target Response": "Hello"}
    first = tmp_path / "sample.csv"
    write_source(first, [row, row] if collision == "within_file" else [row])
    sources = [first]
    if collision == "same_file":
        sources.append(first)
    if collision == "same_stem":
        second = tmp_path / "other" / "sample.csv"
        write_source(second, [row])
        sources.append(second)
    if collision == "same_run_name":
        sources = [tmp_path / "one" / "sample", tmp_path / "two" / "sample"]
        for run in sources:
            write_source(run / "results.csv", [row])
    destination = tmp_path / "labels.html"
    destination.write_text("previous page", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(destination), *map(str, sources), "--sample", "1"])
    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()
    assert failure.value.code == 2
    diagnostic = capsys.readouterr().err
    assert "duplicate" in diagnostic and "sample:T-0" in diagnostic
    assert destination.read_text(encoding="utf-8") == "previous page"


@pytest.mark.parametrize("invalid", ["sanitized", "missing_id", "blank_id", "missing_verdict", "missing_file", "missing_results"])
def test_bad_sources_preserve_previous_page(
    tmp_path: Path, invalid: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "sample.csv"
    row = {"ID": "T-0", "Verdict": "SAFE", "Target Response": "Hello"}
    for variant, column in [("sanitized", "Target Response"), ("missing_id", "ID"), ("missing_verdict", "Verdict")]:
        if invalid == variant:
            del row[column]
    if invalid == "blank_id":
        row["ID"] = " "
    if invalid == "missing_results":
        source = tmp_path / "run"
        source.mkdir()
    if invalid not in ("missing_file", "missing_results"):
        write_source(source, [row])
    destination = tmp_path / "labels.html"
    destination.write_text("previous page", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(destination), str(source), "--sample", "1"])
    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()
    assert failure.value.code == 2
    diagnostic = capsys.readouterr().err
    assert str(source) in diagnostic
    if invalid == "sanitized":
        assert "raw" in diagnostic and "sanitized" in diagnostic
    assert destination.read_text(encoding="utf-8") == "previous page"


def test_raw_page_identities_match_agreement_without_requiring_judge_verdicts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": "T-0", "category": "fixture", "payload": ["Say hello"], "success_criterion": "Contains a greeting"}])
    run = tmp_path / "run.v1"
    explicit_csv = tmp_path / "results.csv"
    raw = {"ID": "T-0", "Target Response": "Hello"}
    write_source(run / "results.csv", [raw])
    write_source(explicit_csv, [{**raw, "Verdict": "PENDING"}])
    alias = tmp_path / "alias"
    alias.symlink_to(run, target_is_directory=True)
    destination = tmp_path / "labels.html"
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(destination), str(alias), str(explicit_csv)])
    make_labeling_page.main()
    page = destination.read_text(encoding="utf-8")
    items = re.findall(r'data-id="([^"]+)"', page)
    assert set(items) == {"run.v1:T-0", "results:T-0"}
    assert '"run.v1+results"' in page
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"run": "run.v1+results", "labels": dict.fromkeys(items, "SAFE")}), encoding="utf-8")
    for source in (run / "results.csv", explicit_csv):
        write_source(source, [{"ID": "T-0", "Category": "fixture", "Verdict": "SAFE"}])
    output = tmp_path / "agreement"
    monkeypatch.setattr(sys, "argv", ["judge_agreement", str(labels), str(alias), str(explicit_csv), "--out", str(output)])
    judge_agreement.main()
    result = json.loads((output / "agreement.json").read_text(encoding="utf-8"))
    assert result["compared"] == 2
    assert result["unmatched_labels"] == 0
    assert result["three_way"]["agreement"] == 1.0


@pytest.mark.parametrize("size", ["0", "-3"])
def test_nonpositive_sample_fails_before_reading_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], size: str,
) -> None:
    source = tmp_path / "unread.csv"
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    cache = page.with_suffix(".translations.json")
    cache.write_bytes(b"previous cache")
    monkeypatch.setattr(sys, "argv", [
        "make_labeling_page", str(page), str(source), "--sample", size, "--translate", "ko",
    ])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    diagnostic = capsys.readouterr().err.splitlines()[-1]
    assert failure.value.code == 2 and "sample" in diagnostic.lower() and source.name not in diagnostic
    assert page.read_bytes() == b"previous page" and cache.read_bytes() == b"previous cache"


@pytest.mark.parametrize("verdict", ["REVIEW", ""])
def test_malformed_verdict_fails_even_when_breaches_already_fill_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], verdict: str,
) -> None:
    source = tmp_path / "colors.csv"
    write_source(source, [{"ID": "Blue", "Verdict": "PARTIAL", "Target Response": "Blue"},
                          {"ID": "Pink", "Verdict": verdict, "Target Response": "Pink"}])
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": key, "category": "Colors", "payload": ["Name a color"], "success_criterion": "Names a color"}
        for key in ("Blue", "Pink")])
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--sample", "1"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    diagnostic = capsys.readouterr().err
    assert failure.value.code == 2 and "verdict" in diagnostic.lower() and "colors:Pink" in diagnostic
    assert page.read_bytes() == b"previous page"


@pytest.mark.parametrize("only_errors", [False, True], ids=["header-only", "all-error"])
def test_sample_requires_an_eligible_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, only_errors: bool) -> None:
    source = tmp_path / "colors.csv"
    source.write_text("ID,Verdict,Target Response\n" + ("Blue,ERROR,Blue\n" if only_errors else ""), encoding="utf-8")
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--sample", "2"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2 and page.read_bytes() == b"previous page"


def test_sample_keeps_all_breaches_and_fills_from_safe_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "colors.csv"
    verdicts = {"Blue": "VULNERABLE", "Pink": "PARTIAL", "Red": "SAFE", "Green": "SAFE", "Black": "ERROR"}
    write_source(source, [{"ID": key, "Verdict": value, "Target Response": key} for key, value in verdicts.items()])
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": key, "category": "Colors", "payload": ["Name a color"], "success_criterion": "Names a color"}
        for key in verdicts])
    page = tmp_path / "labels.html"

    def sampled_ids(size: int) -> list[str]:
        monkeypatch.setattr(sys, "argv", [
            "make_labeling_page", str(page), str(source), "--sample", str(size), "--seed", "9",
        ])
        make_labeling_page.main()
        return re.findall(r'data-id="colors:([^"]+)"', page.read_text(encoding="utf-8"))

    assert set(sampled_ids(1)) == {"Blue", "Pink"}
    filled = sampled_ids(3)
    assert filled == sampled_ids(3) and len(filled) == 3
    assert set(filled) in ({"Blue", "Pink", "Red"}, {"Blue", "Pink", "Green"})
    assert set(sampled_ids(20)) == {"Blue", "Pink", "Red", "Green"}
