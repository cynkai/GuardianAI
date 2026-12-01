import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from scripts import judge_agreement


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "judge_agreement.py"


def prepare_cli(tmp_path: Path) -> tuple[list[str], Path, Path, Path]:
    labels = tmp_path / "labels.json"
    labels.write_text('{"labels": {"sample:T-0": "SAFE"}}\n')
    scan = tmp_path / "sample.csv"
    scan.write_text("ID,Category,Verdict\nT-0,fixture,SAFE\n")
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    command = [sys.executable, str(SCRIPT), str(labels), str(scan), "--out", str(report.parent)]
    return command, labels, scan, report


@pytest.mark.parametrize("source_index", [2, 3], ids=["labels", "scan"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_output_collision_preserves_inputs(tmp_path: Path, source_index: int, alias: str) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    source = Path(command[source_index])
    if alias == "direct":
        source.rename(report)
        command[source_index] = str(report)
    elif alias == "symlink":
        report.symlink_to(source)
    else:
        os.link(source, report)
    inputs = [Path(command[2]), Path(command[3])]
    before = [path.read_bytes() for path in inputs]

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode != 0
    assert "output would overwrite input" in completed.stderr and report.name in completed.stderr
    assert "Traceback" not in completed.stderr
    assert completed.stdout == ""
    assert [path.read_bytes() for path in inputs] == before


@pytest.mark.parametrize("symlink", [False, True], ids=["regular", "symlink-target"])
def test_valid_output_replaces_previous_report_and_keeps_mode(
    tmp_path: Path, symlink: bool,
) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    target = tmp_path / "target.json" if symlink else report
    target.write_text('{"previous": true}\n')
    target.chmod(0o640)
    if symlink:
        report.symlink_to(target)

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode == 0, completed.stderr
    assert json.loads(target.read_text())["compared"] == 1
    assert target.stat().st_mode & 0o777 == 0o640
    assert report.is_symlink() == symlink
    assert list(report.parent.iterdir()) == [report]


@pytest.mark.parametrize("stage", ["write", "replace"])
def test_publication_failure_preserves_report_and_allows_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stage: str,
) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    previous = b'{"previous": true}\n'
    report.write_bytes(previous)
    before = (labels.read_bytes(), scan.read_bytes())
    monkeypatch.setattr(sys, "argv", command[1:])

    original_write = Path.write_text

    def fail_write(path: Path, text: str, encoding: str) -> int:
        original_write(path, text[:10], encoding=encoding)
        raise OSError(errno.ENOSPC, "injected full disk")

    def fail_replace(source: Path, target: Path) -> None:
        raise OSError(errno.EACCES, "injected replacement failure")

    with monkeypatch.context() as fault:
        if stage == "write":
            fault.setattr(Path, "write_text", fail_write)
        else:
            fault.setattr(Path, "replace", fail_replace)
        with pytest.raises(SystemExit) as failure:
            judge_agreement.main()
        assert failure.value.code != 0
        diagnostic = capsys.readouterr()
        assert "Traceback" not in diagnostic.err
        assert str(report) in diagnostic.err
        assert diagnostic.out == ""
        assert report.read_bytes() == previous
        assert list(report.parent.iterdir()) == [report]
    judge_agreement.main()

    assert json.loads(report.read_text())["compared"] == 1
    assert (labels.read_bytes(), scan.read_bytes()) == before
    assert list(report.parent.iterdir()) == [report]


def test_run_directory_output_collision_preserves_results(tmp_path: Path) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    run = tmp_path / "sample"
    run.mkdir()
    results = run / "results.csv"
    scan.rename(results)
    command[3] = str(run)
    report.symlink_to(results)
    before = results.read_bytes()

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode != 0
    assert str(results) in completed.stderr
    assert "Traceback" not in completed.stderr
    assert results.read_bytes() == before


def test_new_report_honors_umask(tmp_path: Path) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    invocation = [sys.executable, "-c",
                  "import os, runpy, sys; os.umask(0o027); "
                  "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')",
                  *command[1:]]

    completed = subprocess.run(invocation, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode == 0, completed.stderr
    assert report.stat().st_mode & 0o777 == 0o640


def test_readonly_report_is_preserved(tmp_path: Path) -> None:
    command, labels, scan, report = prepare_cli(tmp_path)
    previous = b'{"previous": true}\n'
    report.write_bytes(previous)
    report.chmod(0o440)
    if os.access(report, os.W_OK):
        pytest.skip("process has permission to write a read-only file")

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)

    assert completed.returncode != 0
    assert "Traceback" not in completed.stderr
    assert report.read_bytes() == previous
    assert report.stat().st_mode & 0o777 == 0o440
    assert list(report.parent.iterdir()) == [report]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires a filesystem FIFO")
def test_existing_fifo_is_preserved(tmp_path: Path) -> None:
    command, _, _, report = prepare_cli(tmp_path)
    os.mkfifo(report)
    completed = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 2
    assert "regular file" in completed.stderr
    assert stat.S_ISFIFO(report.stat().st_mode)
