import csv
import json
from pathlib import Path
import re
import sys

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
    for source in (run / "results.csv", explicit_csv):
        write_source(source, [{"ID": "T-0", "Target Response": "Hello"}])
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
