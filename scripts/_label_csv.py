"""CSV input shared by offline annotation and agreement reports."""

import csv
import os
import pathlib
import sys
from collections.abc import Iterator
from itertools import chain
from threading import Lock

import pandas as pd
from pandas.io.common import get_handle

_CSV_LIMIT_LOCK = Lock()


def resolve_scan_source(source: str | pathlib.Path) -> tuple[str, pathlib.Path]:
    """Use a run directory's resolved name or an explicit CSV's filename stem."""
    path = pathlib.Path(source)
    if path.is_dir():
        return path.resolve().name, path / "results.csv"
    return path.stem, path


def _records(lines: Iterator[str]) -> Iterator[list[str]]:
    """Skip blank physical lines between records and retain them within quoted fields."""
    number = 0
    for line in lines:
        if not line.strip(" \t\r\n"):
            continue
        number += 1
        reader = csv.reader(chain((line,), lines), strict=True)
        try:
            row = next(reader)
        except csv.Error as exc:
            raise ValueError(f"invalid CSV at record {number}: {exc}") from exc
        if any("\x00" in field for field in row):
            raise ValueError(f"CSV record {number} contains a NUL character")
        yield row


def read_label_csv(source: pathlib.Path, used_columns: set[str], *, project: bool = False) -> pd.DataFrame:
    """Verify headers and record widths before pandas infers indexes or projects columns."""
    before = source.stat()
    with get_handle(source, "r", compression="infer", encoding="utf-8-sig") as handles, _CSV_LIMIT_LOCK:
        # The stdlib limit is process-wide. Permit the long response fields supported by pandas.
        previous_limit = csv.field_size_limit(sys.maxsize)
        try:
            records = _records(iter(handles.handle))
            header = next(records, None)
            if header is None:
                raise ValueError("CSV has no header")
            duplicates = sorted(column for column in used_columns if header.count(column) > 1)
            if duplicates:
                raise ValueError(f"duplicate CSV columns: {', '.join(duplicates)}")
            for number, row in enumerate(records, start=2):
                if len(row) != len(header):
                    raise ValueError(f"CSV record {number}: expected {len(header)} fields, found {len(row)}")
        finally:
            csv.field_size_limit(previous_limit)
    frame = pd.read_csv(source, usecols=sorted(used_columns) if project else None,
                        dtype=str, keep_default_na=False)
    after = source.stat()
    if (not os.path.samestat(before, after) or before.st_mtime_ns != after.st_mtime_ns
            or before.st_size != after.st_size):
        raise ValueError("CSV changed while it was being read")
    return frame
