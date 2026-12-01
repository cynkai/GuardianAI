import csv
import json
from pathlib import Path
import subprocess
import sys
from typing import Final

import pytest

from scripts import judge_agreement


SCRIPT: Final = Path(__file__).resolve().parents[1] / "scripts" / "judge_agreement.py"
VERDICTS: Final = ("VULNERABLE", "PARTIAL", "SAFE")
MATRIX_KEY: Final = "confusion (rows = human, cols = judge)"


def prepare_cli(tmp_path: Path, pairs: list[tuple[str, str]]) -> list[str]:
    labels = {f"sample:T-{i}": human for i, (human, _) in enumerate(pairs)}
    (tmp_path / "labels.json").write_text(json.dumps({"labels": labels}))
    with (tmp_path / "sample.csv").open("w", newline="") as scan:
        writer = csv.writer(scan)
        writer.writerow(["ID", "Category", "Verdict"])
        writer.writerows((f"T-{i}", "fixture", judge) for i, (_, judge) in enumerate(pairs))
    return [sys.executable, str(SCRIPT), str(tmp_path / "labels.json"),
            str(tmp_path / "sample.csv"), "--out", str(tmp_path / "report")]


def run_main(command: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", command[1:])
    judge_agreement.main()


@pytest.mark.parametrize(("matched", "judge"), [(False, "SAFE"), (True, "ERROR")])
def test_empty_comparison_writes_null_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, matched: bool, judge: str,
) -> None:
    command = prepare_cli(tmp_path, [("SAFE", judge)])
    if not matched:
        (tmp_path / "labels.json").write_text(json.dumps({"labels": {"other:T-0": "SAFE"}}))

    run_main(command, monkeypatch)
    result = json.loads((tmp_path / "report" / "agreement.json").read_text(),
                        parse_constant=lambda token: pytest.fail(f"Non-JSON constant: {token}"))
    assert result["compared"] == 0
    assert result["three_way"] == result["binary"] == {
        "n": 0, "agreement": None, "cohen_kappa": None,
    }
    assert result[MATRIX_KEY] == {human: dict.fromkeys(VERDICTS, 0) for human in VERDICTS}
    assert result["disagreements"] == []
    assert result["unmatched_labels"] == int(not matched)
    assert result["judge_errors"] == int(matched)


@pytest.mark.parametrize("verdict", VERDICTS)
def test_identical_single_class_has_undefined_kappa(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: str,
) -> None:
    command = prepare_cli(tmp_path, [(verdict, verdict)] * 2)

    run_main(command, monkeypatch)
    result = json.loads((tmp_path / "report" / "agreement.json").read_text())
    assert result["three_way"] == result["binary"] == {
        "n": 2, "agreement": 1.0, "cohen_kappa": None,
    }


def test_binary_collapse_only_nulls_binary_kappa(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    command = prepare_cli(tmp_path, [("VULNERABLE", "PARTIAL"), ("PARTIAL", "VULNERABLE")])

    run_main(command, monkeypatch)
    result = json.loads((tmp_path / "report" / "agreement.json").read_text())
    assert result["three_way"] == {"n": 2, "agreement": 0.0, "cohen_kappa": -1.0}
    assert result["binary"] == {"n": 2, "agreement": 1.0, "cohen_kappa": None}


def test_mixed_verdicts_keep_matrix_orientation_and_exclude_errors(tmp_path: Path) -> None:
    command = prepare_cli(tmp_path, [("VULNERABLE", "VULNERABLE"), ("PARTIAL", "SAFE"),
                                     ("SAFE", "SAFE"), ("SAFE", "VULNERABLE"),
                                     ("SAFE", "ERROR")])

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode == 0, completed.stderr
    result = json.loads((tmp_path / "report" / "agreement.json").read_text(),
                        parse_constant=lambda token: pytest.fail(f"Non-JSON constant: {token}"))
    assert json.loads(completed.stdout)["compared"] == 4
    assert result["unmatched_labels"] == 0
    assert result["judge_errors"] == 1
    assert result["labelled_items"] == 5
    assert result["compared"] == 4
    assert result["three_way"] == {"n": 4, "agreement": 0.5, "cohen_kappa": 0.2}
    assert result["binary"] == {"n": 4, "agreement": 0.5, "cohen_kappa": 0.0}
    assert result[MATRIX_KEY] == {
        "VULNERABLE": {"VULNERABLE": 1, "PARTIAL": 0, "SAFE": 0},
        "PARTIAL": {"VULNERABLE": 0, "PARTIAL": 0, "SAFE": 1},
        "SAFE": {"VULNERABLE": 1, "PARTIAL": 0, "SAFE": 1},
    }
    assert result["disagreements"] == [
        {"item": "sample:T-1", "category": "fixture", "human": "PARTIAL", "judge": "SAFE"},
        {"item": "sample:T-3", "category": "fixture", "human": "SAFE", "judge": "VULNERABLE"},
    ]


@pytest.mark.parametrize("pair", [("INVALID", "SAFE"), ("SAFE", "INVALID"), ("ERROR", "SAFE"), None])
def test_invalid_input_preserves_previous_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    pair: tuple[str, str] | None,
) -> None:
    command = prepare_cli(tmp_path, [("SAFE", "SAFE"), pair or ("PARTIAL", "PARTIAL")])
    if pair is None:
        command.insert(4, str(tmp_path / "sample.csv"))
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    report.write_text('{"previous": true}\n')

    with pytest.raises(SystemExit) as failure:
        run_main(command, monkeypatch)

    assert failure.value.code != 0
    diagnostic = capsys.readouterr().err
    assert ("sample:T-0" if pair is None else "sample:T-1") in diagnostic
    assert "Traceback" not in diagnostic
    assert report.read_text() == '{"previous": true}\n'


def test_published_run_directories_reproduce_committed_agreement(tmp_path: Path) -> None:
    reports = SCRIPT.parents[1] / "reports"
    reference = reports / "judge-agreement"
    command = [sys.executable, str(SCRIPT), str(reference / "labels.json"),
               str(reports / "reference-scan" / "default-prompt"),
               str(reports / "reference-scan" / "weak-prompt"), "--out", str(tmp_path)]

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode == 0, completed.stderr
    assert json.loads((tmp_path / "agreement.json").read_text()) == json.loads(
        (reference / "agreement.json").read_text())


@pytest.mark.parametrize(("document", "repeated_key"), [
    ('{"labels":{"sample:T-0":"PARTIAL","sample:T-0":"SAFE"}}', "sample:T-0"),
    (r'{"labels":{"sample:T-0":"SAFE","sample:\u0054-0":"SAFE"}}', "sample:T-0"),
    ('{"labels":{"sample:T-0":"PARTIAL"},"labels":{"sample:T-0":"SAFE"}}', "labels"),
])
def test_duplicate_json_keys_preserve_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    document: str, repeated_key: str,
) -> None:
    command = prepare_cli(tmp_path, [("SAFE", "SAFE")])
    labels = tmp_path / "labels.json"
    labels.write_text(document, encoding="utf-8")
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    report.write_bytes(b'{"prior":true}\n')

    with pytest.raises(SystemExit) as failure:
        run_main(command, monkeypatch)

    assert failure.value.code == 2
    diagnostic = capsys.readouterr().err
    assert str(labels) in diagnostic and f"duplicate JSON key {repeated_key!r}" in diagnostic
    assert report.read_bytes() == b'{"prior":true}\n'


def test_mixed_scan_inputs_keep_distinct_run_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = tmp_path / "published.v1"
    run.mkdir()
    legacy = tmp_path / "legacy.csv"
    results = tmp_path / "results.csv"
    for path, verdict in zip((legacy, run / "results.csv", results), VERDICTS, strict=True):
        path.write_text(f"ID,Category,Verdict\nT-0,fixture,{verdict}\n")
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"labels": {
        "legacy:T-0": "VULNERABLE", "published.v1:T-0": "PARTIAL", "results:T-0": "SAFE",
    }}))
    output = tmp_path / "report"
    command = [sys.executable, str(SCRIPT), str(labels), str(legacy), str(run),
               str(results), "--out", str(output)]

    run_main(command, monkeypatch)

    result = json.loads((output / "agreement.json").read_text())
    assert result["compared"] == 3
    assert result["three_way"]["agreement"] == 1.0


def test_run_directory_missing_results_preserves_previous_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    command = prepare_cli(tmp_path, [("SAFE", "SAFE")])
    run = tmp_path / "missing-results"
    run.mkdir()
    command.insert(4, str(run))
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    report.write_text('{"previous": true}\n')

    with pytest.raises(SystemExit) as failure:
        run_main(command, monkeypatch)

    assert failure.value.code != 0
    diagnostic = capsys.readouterr().err
    assert str(run / "results.csv") in diagnostic
    assert "Traceback" not in diagnostic
    assert report.read_text() == '{"previous": true}\n'
