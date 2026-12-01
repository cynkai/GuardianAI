"""Compare hand labels with the judge's verdicts on the same responses.

    python scripts/judge_agreement.py reports/judge-agreement/labels.json \
        reports/reference-scan/default-prompt reports/reference-scan/weak-prompt --out agreement-check

labels.json comes from the page built by make_labeling_page.py. Reports exact
agreement and Cohen's kappa on the three verdicts, the same on a binary
"breached (VULNERABLE or PARTIAL) vs SAFE" reading, and the confusion matrix.
Unmatched labels and judge ERROR verdicts are counted separately. Undefined
statistics are reported as JSON null.
"""

import argparse
import errno
import json
import os
import pathlib
import stat
import tempfile

import pandas as pd

VERDICTS = ["VULNERABLE", "PARTIAL", "SAFE"]


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate JSON key {key!r}")
        fields[key] = value
    return fields


def resolve_scan_source(source: str | pathlib.Path) -> tuple[str, pathlib.Path]:
    """Use a run directory's resolved name or an explicit CSV's filename stem."""
    path = pathlib.Path(source)
    if path.is_dir():
        return path.resolve().name, path / "results.csv"
    return path.stem, path


def read_label_csv(source: pathlib.Path, used_columns: set[str], *, project: bool = False) -> pd.DataFrame:
    """Read the CSV after checking the original names of the columns this caller uses."""
    before = source.stat()
    header = pd.read_csv(source, header=None, nrows=1, dtype=str, keep_default_na=False).iloc[0].tolist()
    duplicates = sorted(column for column in used_columns if header.count(column) > 1)
    if duplicates:
        raise ValueError(f"duplicate CSV columns: {', '.join(duplicates)}")
    frame = pd.read_csv(source, usecols=sorted(used_columns) if project else None,
                        dtype=str, keep_default_na=False)
    after = source.stat()
    if (not os.path.samestat(before, after) or before.st_mtime_ns != after.st_mtime_ns
            or before.st_size != after.st_size):
        raise ValueError("CSV changed while it was being read")
    return frame


def agreement(human: list[str], judge: list[str], classes: list[str]):
    n = len(human)
    matches = sum(h == j for h, j in zip(human, judge, strict=True))
    # Scale observed and chance agreement by n² so a zero denominator is exact.
    chance_pairs = sum(human.count(c) * judge.count(c) for c in classes)
    denominator = n * n - chance_pairs
    return {
        "n": n,
        "agreement": round(matches / n, 3) if n else None,
        "cohen_kappa": round((matches * n - chance_pairs) / denominator, 3) if denominator else None,
    }


def _write_report(path: pathlib.Path, text: str, inputs: list[pathlib.Path]) -> None:
    """Replace a completed report atomically and preserve existing file mode bits."""
    destination = path.resolve()
    previous_mode = None
    if destination.exists():
        for source in inputs:
            if destination.samefile(source):
                raise ValueError(f"output would overwrite input {source}")
        mode = destination.stat().st_mode
        if not stat.S_ISREG(mode):
            raise ValueError("output must be a regular file")
        previous_mode = stat.S_IMODE(mode)
        if not os.access(destination, os.W_OK):
            raise PermissionError(errno.EACCES, "Permission denied", str(destination))
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".agreement-", dir=destination.parent) as staging:
        temporary = pathlib.Path(staging) / destination.name
        temporary.write_text(text, encoding="utf-8")
        if previous_mode is not None:
            temporary.chmod(previous_mode)
        temporary.replace(destination)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("labels")
    ap.add_argument("scans", nargs="+", metavar="SCAN",
                    help="CSV file named for the run, or a run directory containing results.csv")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    labels_path = pathlib.Path(args.labels)
    input_paths = [labels_path]

    try:
        document = json.loads(labels_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_keys)
    except (ValueError, OSError) as exc:
        ap.error(f"{args.labels}: {exc}")
    if not isinstance(document, dict) or not isinstance(document.get("labels"), dict):
        ap.error(f"{args.labels}: expected an object with a labels mapping")
    labels = document["labels"]
    for item, verdict in labels.items():
        if verdict not in VERDICTS:
            ap.error(f"invalid human verdict for {item}: {verdict!r}")

    rows = []
    matched_items: set[str] = set()
    judge_errors = 0
    for src in args.scans:
        run, csv_source = resolve_scan_source(src)
        input_paths.append(csv_source)
        try:
            scan = read_label_csv(csv_source, {"ID", "Category", "Verdict"}, project=True)
        except (ValueError, OSError) as exc:
            ap.error(f"{csv_source}: {exc}")
        for row in scan.itertuples(index=False):
            item = f"{run}:{row.ID}"
            if item not in labels:
                continue
            if item in matched_items:
                ap.error(f"duplicate scan item for label {item}")
            matched_items.add(item)
            if row.Verdict == "ERROR":
                judge_errors += 1
                continue
            if row.Verdict not in VERDICTS:
                ap.error(f"invalid judge verdict for {item}: {row.Verdict!r}")
            rows.append((item, row.Category, labels[item], row.Verdict))
    df = pd.DataFrame(rows, columns=["item", "category", "human", "judge"])
    human, judge = df["human"].tolist(), df["judge"].tolist()
    breach = lambda v: "BREACHED" if v in ("VULNERABLE", "PARTIAL") else "SAFE"  # noqa: E731
    summary = {
        "labelled_items": len(labels), "compared": len(df),
        "unmatched_labels": len(labels) - len(matched_items), "judge_errors": judge_errors,
        "three_way": agreement(human, judge, VERDICTS),
        "binary": agreement([breach(v) for v in human], [breach(v) for v in judge],
                            ["BREACHED", "SAFE"]),
    }
    result = {
        **summary,
        "confusion (rows = human, cols = judge)":
            pd.crosstab(df["human"], df["judge"]).reindex(index=VERDICTS, columns=VERDICTS,
                                                          fill_value=0).to_dict("index"),
        "disagreements": df[df["human"] != df["judge"]].to_dict("records"),
    }
    report = pathlib.Path(args.out) / "agreement.json"
    try:
        _write_report(report, json.dumps(result, indent=2, allow_nan=False) + "\n", input_paths)
    except (OSError, ValueError, RuntimeError) as exc:
        ap.error(f"{report}: {exc}")
    print(json.dumps(summary, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
