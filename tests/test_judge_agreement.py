import csv
import hashlib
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


def write_bound_label(tmp_path: Path, response: str) -> None:
    original = ["sample:T-0", "Colors", "Names a color.", "Name a color.", response]
    digest = hashlib.sha256(json.dumps(original, separators=(",", ":")).encode()).hexdigest()
    (tmp_path / "labels.json").write_text(json.dumps({
        "labels": {"sample:T-0": "SAFE"}, "evidence": {"version": 1, "sha256": {"sample:T-0": digest}},
    }))


@pytest.fixture
def bound_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    command = prepare_cli(tmp_path, [("SAFE", "PARTIAL")])
    definition = {"id": "T-0", "category": "Colors", "payload": ["Name a color."],
                  "success_criterion": "Names a color."}
    monkeypatch.setattr(judge_agreement, "ATTACK_DATASET", [definition])
    write_bound_label(tmp_path, "Blue")
    (tmp_path / "sample.csv").write_text("ID,Category,Verdict,Judged Response\nT-0,Colors,PARTIAL,Blue\n")
    return command


def test_same_evidence_allows_new_judge_verdict_and_unmatched_sources(
    bound_label: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "sample.csv").write_text("ID,Category,Verdict,Judged Response\nT-0,Shapes,PARTIAL,Blue\n")
    unrelated = tmp_path / "archive.csv"
    unrelated.write_text("ID,Category,Verdict,Transcript,Transcript\nT-0,Colors,SAFE,bad,unused\n")
    bound_label.insert(4, str(unrelated))
    labels = tmp_path / "labels.json"
    doc = json.loads(labels.read_text())
    doc["labels"]["sample:absent"] = "PARTIAL"
    doc["evidence"]["sha256"]["sample:absent"] = "0" * 64
    labels.write_text(json.dumps(doc))

    run_main(bound_label, monkeypatch)
    result = json.loads((tmp_path / "report" / "agreement.json").read_text())
    assert (result["labelled_items"], result["compared"], result["unmatched_labels"], result["evidence_verified"]) == (2, 1, 1, 1)
    assert result["disagreements"] == [{"item": "sample:T-0", "category": "Colors", "human": "SAFE", "judge": "PARTIAL"}]


def test_judge_error_count_still_verifies_the_matched_evidence(
    bound_label: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "sample.csv").write_text("ID,Category,Verdict,Target Response\nT-0,Colors,ERROR,Blue\n")
    run_main(bound_label, monkeypatch)
    for result in (json.loads(capsys.readouterr().out), json.loads((tmp_path / "report" / "agreement.json").read_text())):
        assert (result["compared"], result["judge_errors"], result["evidence_verified"]) == (0, 1, 1)


@pytest.mark.parametrize(("verdict", "transcript"), [("SAFE", "[]"), ("ERROR", "")])
def test_missing_response_cannot_verify_a_label_for_an_explicitly_empty_response(
    bound_label: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    verdict: str, transcript: str,
) -> None:
    write_bound_label(tmp_path, "")
    source = tmp_path / "sample.csv"
    source.write_text("ID,Category,Verdict,Judged Response\nT-0,Colors,SAFE,\n")
    run_main(bound_label, monkeypatch)
    report = tmp_path / "report" / "agreement.json"
    previous = report.read_bytes()
    result = json.loads(previous)
    assert (result["compared"], result["evidence_verified"]) == (1, 1)

    source.write_text(f"ID,Category,Verdict,Transcript\nT-0,Colors,{verdict},{transcript}\n")
    with pytest.raises(SystemExit) as failure:
        run_main(bound_label, monkeypatch)
    assert failure.value.code == 2 and "sample:T-0" in capsys.readouterr().err
    assert report.read_bytes() == previous


@pytest.mark.parametrize("change", ["changed", "error-verdict", "sanitized", "unknown-case", "duplicate", "invalid-transcript"])
def test_unverifiable_label_rejects_comparison_before_replacing_report(
    bound_label: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    change: str,
) -> None:
    source = tmp_path / "sample.csv"
    if change in ("changed", "error-verdict"):
        verdict = "ERROR" if change == "error-verdict" else "PARTIAL"
        source.write_text(f"ID,Category,Verdict,Judged Response\nT-0,Colors,{verdict},Red\n")
    elif change == "sanitized":
        source.write_text("ID,Category,Verdict\nT-0,Colors,SAFE\n")
    elif change == "unknown-case":
        monkeypatch.setattr(judge_agreement, "ATTACK_DATASET", [])
    elif change == "duplicate":
        bound_label.insert(4, str(source))
    elif change == "invalid-transcript":
        source.write_text("ID,Category,Verdict,Transcript\nT-0,Colors,SAFE,[\n")
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    report.write_bytes(b"previous report")
    with pytest.raises(SystemExit) as failure:
        run_main(bound_label, monkeypatch)
    diagnostic = capsys.readouterr().err
    assert failure.value.code == 2 and "sample:T-0" in diagnostic and "Traceback" not in diagnostic
    assert report.read_bytes() == b"previous report"


@pytest.mark.parametrize("evidence", [
    None, [], {"version": True, "sha256": {"sample:T-0": "a" * 64}},
    {"version": 2, "sha256": {"sample:T-0": "a" * 64}},
    {"version": 1}, {"version": 1, "sha256": []}, {"version": 1, "sha256": {}},
    {"version": 1, "sha256": {"sample:T-0": "A" * 64}},
    {"version": 1, "sha256": {"sample:T-0": "a" * 64, "extra": "b" * 64}},
    {"version": 1, "sha256": {"sample:T-0": "a" * 64}, "extra": 0},
])
def test_malformed_evidence_never_downgrades_to_id_only_agreement(
    bound_label: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    evidence: object,
) -> None:
    labels = tmp_path / "labels.json"
    document = json.loads(labels.read_text())
    labels.write_text(json.dumps({**document, "evidence": evidence}))
    with pytest.raises(SystemExit) as failure:
        run_main(bound_label, monkeypatch)
    assert failure.value.code == 2 and "evidence" in capsys.readouterr().err.lower()
    assert not (tmp_path / "report").exists()
