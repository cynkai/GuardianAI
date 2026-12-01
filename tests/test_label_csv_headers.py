import csv
import gzip
import io
import json
from pathlib import Path
import sys

import pytest

from scripts import judge_agreement, make_labeling_page


FIELDS = ["ID", "Category", "Verdict", "Transcript", "Judged Response", "Target Response"]
VALUES = ["T-0", "fixture", "SAFE", "", "Hello,\nfriend", "Hello"]


def write_csv(path: Path, extra: list[str]) -> None:
    stream = io.StringIO(newline="")
    stream.write("\ufeff\n\n")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(FIELDS + extra)
    writer.writerow(VALUES + ["conflicting value"] * len(extra))
    data = stream.getvalue().encode("utf-8")
    path.write_bytes(gzip.compress(data) if path.suffix == ".gz" else data)


@pytest.mark.parametrize("column", ["ID", "Category", "Verdict"])
@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
def test_agreement_rejects_duplicate_columns_before_overwriting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], column: str,
    suffix: str,
) -> None:
    source = tmp_path / ("sample" + suffix)
    write_csv(source, [column])
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"labels": {f"{source.stem}:T-0": "SAFE"}}))
    report = tmp_path / "report" / "agreement.json"
    report.parent.mkdir()
    report.write_text("previous report")
    monkeypatch.setattr(sys, "argv", ["judge_agreement", str(labels), str(source), "--out", str(report.parent)])

    with pytest.raises(SystemExit) as failure:
        judge_agreement.main()

    diagnostic = capsys.readouterr().err
    assert failure.value.code == 2
    assert str(source) in diagnostic and column in diagnostic and "duplicate" in diagnostic
    assert "Traceback" not in diagnostic
    assert report.read_text() == "previous report"


@pytest.mark.parametrize("column", ["ID", "Transcript", "Judged Response", "Target Response", "Verdict"])
@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
def test_label_page_rejects_duplicate_columns_before_overwriting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], column: str,
    suffix: str,
) -> None:
    source = tmp_path / ("sample" + suffix)
    write_csv(source, [column])
    page = tmp_path / "labels.html"
    page.write_text("previous page")
    command = ["make_labeling_page", str(page), str(source)]
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": "T-0", "category": "fixture", "payload": ["Say hello"], "success_criterion": "Contains a greeting"}])
    if column == "Verdict":
        command += ["--sample", "1"]
    monkeypatch.setattr(sys, "argv", command)

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    diagnostic = capsys.readouterr().err
    assert failure.value.code == 2
    assert str(source) in diagnostic and column in diagnostic and "duplicate" in diagnostic
    assert "Traceback" not in diagnostic
    assert page.read_text() == "previous page"


@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
def test_agreement_preserves_csv_formats_and_unused_duplicate_columns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str,
) -> None:
    source = tmp_path / ("sample" + suffix)
    write_csv(source, ["Note", "Note", "Verdict.1", "Target Response"])
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"labels": {f"{source.stem}:T-0": "SAFE"}}))
    report = tmp_path / "report"
    monkeypatch.setattr(sys, "argv", ["judge_agreement", str(labels), str(source), "--out", str(report)])

    judge_agreement.main()

    result = json.loads((report / "agreement.json").read_text())
    assert result["compared"] == 1
    assert result["three_way"]["agreement"] == 1.0


@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
def test_label_reader_preserves_csv_formats_and_unused_duplicate_columns(tmp_path: Path, suffix: str) -> None:
    source = tmp_path / ("sample" + suffix)
    write_csv(source, ["Note", "Note", "Verdict", "Verdict.1", "Category"])

    items = make_labeling_page.load_items([source])

    assert len(items) == 1
    assert items[0]["item"] == f"{source.stem}:T-0"
    assert make_labeling_page.response_text(items[0]) == "Hello,\nfriend"


def test_csv_replaced_after_header_check_is_rejected(tmp_path, monkeypatch):
    source = tmp_path / "sample.csv"
    replacement = tmp_path / "replacement.csv"
    write_csv(source, [])
    write_csv(replacement, ["Verdict"])
    read_csv = judge_agreement.pd.read_csv

    def replace_after_header(*args, **kwargs):
        frame = read_csv(*args, **kwargs)
        if kwargs.get("nrows") == 1:
            replacement.replace(source)
        return frame

    monkeypatch.setattr(judge_agreement.pd, "read_csv", replace_after_header)
    with pytest.raises(ValueError, match="CSV changed"):
        judge_agreement.read_label_csv(source, {"ID", "Category", "Verdict"}, project=True)
