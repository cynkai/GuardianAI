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
