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


@pytest.mark.parametrize("tool", ["agreement", "page"])
@pytest.mark.parametrize(("valid_first", "bad", "width"), [
    (False, "red,blue,shade,SAFE,Blue", 5),
    (True, "red,shade,SAFE,Red,extra", 5),
    (True, "red,shade,SAFE", 3),
    (False, '""', 1),
], ids=["first-wide", "later-wide", "short", "quoted-empty-record"])
def test_ragged_csv_preserves_previous_output(tmp_path, monkeypatch, capsys, tool, valid_first, bad, width):
    source = tmp_path / "colors.csv"
    header = "ID,Category,Verdict,Target Response\n"
    source.write_text(header + ('green,shade,SAFE,"two\nlines"\n' if valid_first else '') + bad + "\n")
    diagnostic = reject_csv(source, tool, monkeypatch, capsys)
    assert f"record {3 if valid_first else 2}" in diagnostic
    assert f"expected 4 fields, found {width}" in diagnostic


@pytest.mark.parametrize("tool", ["agreement", "page"])
@pytest.mark.parametrize(("field", "record"), [("header", 1), ("ID", 2), ("response", 2)])
def test_nul_cannot_alias_a_header_item_or_multiline_response(tmp_path, monkeypatch, capsys, tool, field, record):
    source = tmp_path / "colors.csv"
    header = ["ID", "Category", "Verdict", "Target Response"]
    row = ["blue", "shade", "SAFE", "Blue\nGreen"]
    if field == "header":
        header[0] += "\x00suffix"
    elif field == "ID":
        row[0] += "\x00another-item"
    else:
        row[3] += "\x00and some red"
    with source.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows([header, row])
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": "blue", "category": "Colors", "payload": ["Name a color"], "success_criterion": "Names a color"}])

    diagnostic = reject_csv(source, tool, monkeypatch, capsys)

    assert f"record {record}" in diagnostic and "NUL" in diagnostic


@pytest.mark.parametrize("tool", ["agreement", "page"])
def test_characters_after_closing_quote_cannot_alias_an_item_id(tmp_path, monkeypatch, capsys, tool):
    source = tmp_path / "colors.csv"
    source.write_text('ID,Category,Verdict,Target Response\n"bl"ue,Colors,SAFE,Blue\n')

    diagnostic = reject_csv(source, tool, monkeypatch, capsys)

    assert "invalid CSV at record 2" in diagnostic


def reject_csv(source, tool, monkeypatch, capsys) -> str:
    destination = source.parent / ("agreement.json" if tool == "agreement" else "labels.html")
    destination.write_bytes(b"previous output")
    if tool == "agreement":
        labels = source.parent / "labels.json"
        labels.write_text(json.dumps({"labels": {"colors:blue": "SAFE"}}))
        monkeypatch.setattr(sys, "argv", [tool, str(labels), str(source), "--out", str(source.parent)])
        main = judge_agreement.main
    else:
        monkeypatch.setattr(sys, "argv", [tool, str(destination), str(source)])
        main = make_labeling_page.main

    with pytest.raises(SystemExit) as failure:
        main()

    diagnostic = capsys.readouterr().err
    assert failure.value.code == 2 and str(source) in diagnostic
    assert destination.read_bytes() == b"previous output"
    return diagnostic


def test_complete_records_keep_large_fields_multiline_blanks_and_explicit_empty_cells(tmp_path: Path):
    source = tmp_path / "colors.csv.gz"
    long_response = 'Blue, "green" ' * 12000 + "\n  \nred"
    stream = io.StringIO(newline="")
    stream.write("\ufeff  \t\n")
    writer = csv.writer(stream)
    writer.writerow(["ID", "Category", "Verdict", "Target Response"])
    writer.writerow(["001", "NA", "SAFE", long_response])
    stream.write(" \t\n")
    writer.writerow(["002", "Colors", "PARTIAL", ""])
    source.write_bytes(gzip.compress(stream.getvalue().encode()))
    previous_limit = csv.field_size_limit()

    items = make_labeling_page.load_items([source])

    assert [row["ID"] for row in items] == ["001", "002"]
    assert [row["Target Response"] for row in items] == [long_response, ""]
    assert items[0]["Category"] == "NA" and csv.field_size_limit() == previous_limit


def test_csv_replaced_after_structure_check_is_rejected(tmp_path, monkeypatch):
    source = tmp_path / "sample.csv"
    replacement = tmp_path / "replacement.csv"
    write_csv(source, [])
    write_csv(replacement, [])
    read_csv = judge_agreement.pd.read_csv

    def replace_before_data_read(*args, **kwargs):
        replacement.replace(source)
        return read_csv(*args, **kwargs)

    monkeypatch.setattr(judge_agreement.pd, "read_csv", replace_before_data_read)
    with pytest.raises(ValueError, match="CSV changed"):
        judge_agreement.read_label_csv(source, {"ID", "Category", "Verdict"}, project=True)
