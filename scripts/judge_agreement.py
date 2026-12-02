"""Compare hand labels with the judge's verdicts on the same responses.

    python scripts/judge_agreement.py reports/judge-agreement/labels.json \
        reports/reference-scan/default-prompt reports/reference-scan/weak-prompt --out agreement-check

labels.json comes from the page built by make_labeling_page.py. Reports exact
agreement and Cohen's kappa on the three verdicts, the same on a binary
"breached (VULNERABLE or PARTIAL) vs SAFE" reading, and the confusion matrix.
For labels with evidence digests, use the original raw responses and catalog.
The report counts verified matches, including judge ERROR rows. Unmatched
labels and judge errors are counted separately. Undefined statistics are JSON null.
"""

import argparse
import json
import pathlib
import re
import sys

import pandas as pd

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from guardian.dataset import ATTACK_DATASET  # noqa: E402
from _label_csv import read_label_csv, resolve_scan_source  # noqa: E402
from _label_evidence import RESPONSE_COLUMNS, evidence_digest, response_text  # noqa: E402
from _output import write_output  # noqa: E402

VERDICTS = ["VULNERABLE", "PARTIAL", "SAFE"]


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate JSON key {key!r}")
        fields[key] = value
    return fields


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


def _label_digests(document: dict) -> dict[str, str] | None:
    """Read optional evidence, requiring one digest for each exported label."""
    if "evidence" not in document:
        return None
    evidence = document["evidence"]
    if not isinstance(evidence, dict) or set(evidence) != {"version", "sha256"}:
        raise ValueError("expected evidence with version and sha256 fields")
    if type(evidence["version"]) is not int or evidence["version"] != 1:
        raise ValueError("unsupported evidence version")
    digests = evidence["sha256"]
    if not isinstance(digests, dict) or digests.keys() != document["labels"].keys():
        raise ValueError("evidence must contain one SHA-256 digest for each labelled item")
    for item, digest in digests.items():
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"invalid SHA-256 evidence digest for {item}")
    return digests


def _verified_category(item: str, row: dict[str, str], definition: dict | None, expected: str) -> str:
    """Verify the reviewed card and return the category displayed on it."""
    if not RESPONSE_COLUMNS.intersection(row):
        raise ValueError(f"raw response CSV required to verify evidence for {item}")
    if definition is None:
        raise ValueError(f"no catalog entry to verify evidence for {item}")
    try:
        response = response_text(row)
    except ValueError as exc:
        raise ValueError(f"invalid response evidence for {item}: {exc}") from exc
    if evidence_digest(item, definition, response) != expected:
        raise ValueError(f"evidence mismatch for {item}: use the original response and catalog or label it again")
    return definition["category"]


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
    try:
        digests = _label_digests(document)
    except ValueError as exc:
        ap.error(f"{labels_path}: {exc}")

    rows = []
    matched_items: set[str] = set()
    judge_errors = 0
    catalog = {case["id"]: case for case in ATTACK_DATASET} if digests is not None else {}
    required = {"ID", "Category", "Verdict"}
    for src in args.scans:
        run, csv_source = resolve_scan_source(src)
        input_paths.append(csv_source)
        verify_run = digests is not None and any(item.startswith(f"{run}:") for item in digests)
        used_columns = required | RESPONSE_COLUMNS if verify_run else required
        try:
            scan = read_label_csv(csv_source, used_columns, project=not verify_run)
        except (ValueError, OSError) as exc:
            ap.error(f"{csv_source}: {exc}")
        missing = required.difference(scan.columns)
        if missing:
            ap.error(f"{csv_source}: missing required columns: {', '.join(sorted(missing))}")
        verdicts = scan[["ID", "Category", "Verdict"]].itertuples(index=False, name=None)
        for position, (case_id, category, verdict) in enumerate(verdicts):
            item = f"{run}:{case_id}"
            if item not in labels:
                continue
            if item in matched_items:
                ap.error(f"duplicate scan item for label {item}")
            if digests is not None:
                try:
                    category = _verified_category(item, scan.iloc[position].to_dict(), catalog.get(case_id), digests[item])
                except ValueError as exc:
                    ap.error(f"{csv_source}: {exc}")
            matched_items.add(item)
            if verdict == "ERROR":
                judge_errors += 1
                continue
            if verdict not in VERDICTS:
                ap.error(f"invalid judge verdict for {item}: {verdict!r}")
            rows.append((item, category, labels[item], verdict))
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
    if digests is not None:
        summary["evidence_verified"] = len(matched_items)
    result = {
        **summary,
        "confusion (rows = human, cols = judge)":
            pd.crosstab(df["human"], df["judge"]).reindex(index=VERDICTS, columns=VERDICTS,
                                                          fill_value=0).to_dict("index"),
        "disagreements": df[df["human"] != df["judge"]].to_dict("records"),
    }
    report = pathlib.Path(args.out) / "agreement.json"
    try:
        report.parent.mkdir(parents=True, exist_ok=True)
        write_output(report, json.dumps(result, indent=2, allow_nan=False) + "\n", input_paths)
    except (OSError, ValueError, RuntimeError) as exc:
        ap.error(str(exc))
    print(json.dumps(summary, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
