"""CSV and PDF report export."""

import io
import json
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from unicodedata import normalize

import pandas as pd

from .config import VERDICT_META
from .scoring import (ASSESSED_VERDICTS, ComparisonCoverage, apply_comparison_coverage, bounded_score,
                      compute_delta, compute_kpis, evaluated_case_ids, finding_rows, measured_avg_cvss,
                      numeric_scores, verdict_groups)

try:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    HAS_FPDF = True
except ImportError:
    HAS_FPDF = False


_REPORT_FONT = Path(__file__).resolve().parents[1] / "assets" / "fonts" / "GothicA1-Regular.ttf"

# Keep the punctuation used in legacy reports readable in core Helvetica.
_PDF_ASCII = str.maketrans({"—": "-", "–": "-", "→": "->", "←": "<-", "…": "...",
                            "‘": "'", "’": "'", "“": '"', "”": '"', "·": "|", "•": "-", "\t": " "})


def _safe(s, n: int | None = 200):
    return normalize("NFC", str(s)).translate(_PDF_ASCII)[:n]


def _conflicting_totals(kpis: dict) -> bool:
    verdict_counts = [kpis.get(field) for field in ("vuln", "partial", "safe")]
    recorded = sum(value for value in verdict_counts if value is not None)
    evaluated = kpis.get("evaluated")
    if evaluated is not None and (recorded > evaluated or (None not in verdict_counts and recorded != evaluated)):
        return True
    n, errors, unclassified = kpis.get("n"), kpis.get("errors"), kpis.get("unclassified")
    if n is None:
        return False
    accounted = (evaluated if evaluated is not None else recorded) + (errors or 0) + (unclassified or 0)
    complete = (evaluated is not None or None not in verdict_counts) and errors is not None and unclassified is not None
    return accounted > n or (complete and accounted != n)


def _evaluated_count(kpis, *, legacy_fallback: bool = True) -> int | None:
    """Retain unknown coverage for historical dictionaries without counts."""
    if _conflicting_totals(kpis):
        return None
    if kpis.get("evaluated") is not None:
        return kpis["evaluated"]
    assessed_counts = [kpis.get(field) for field in ("vuln", "partial", "safe")]
    if all(isinstance(count, int) for count in assessed_counts):
        return sum(assessed_counts)
    default = 0 if legacy_fallback else None
    n, errors, unclassified = kpis.get("n"), kpis.get("errors", default), kpis.get("unclassified", default)
    if n is not None and n in (errors, unclassified):
        return 0
    if all(isinstance(count, int) for count in (n, errors, unclassified)):
        return n - errors - unclassified
    return None


def _row_counts(rows: pd.DataFrame) -> dict:
    counts = verdict_groups(rows).value_counts()
    errors, unclassified = int(counts.get("ERROR", 0)), int(counts.get("UNCLASSIFIED", 0))
    return {"n": len(rows), "evaluated": len(rows) - errors - unclassified, "errors": errors,
            "unclassified": unclassified, "vuln": int(counts.get("VULNERABLE", 0)),
            "partial": int(counts.get("PARTIAL", 0)), "safe": int(counts.get("SAFE", 0))}


def _coverage_conflicts(saved: dict, counts: dict) -> bool:
    return (_evaluated_count(saved) not in (None, counts["evaluated"])
            or any(saved.get(key) not in (None, value) for key, value in counts.items()))


def _pdf_metrics(rows: pd.DataFrame, saved: dict) -> dict:
    """Use recorded verdicts to verify the population behind a saved grade."""
    saved = _summary_metrics(saved)
    if rows.empty or "Verdict" not in rows:
        return saved
    counts = _row_counts(rows)
    if _coverage_conflicts(saved, counts):
        return compute_kpis(rows)
    return {**saved, **counts}


def _count(value) -> int | None:
    if isinstance(value, float) and value.is_integer():
        return int(value) if value >= 0 else None
    try:
        text = str(value).strip()
        return int(text) if text.isdecimal() else None
    except ValueError:
        return None


def _summary_metrics(saved: dict, *, no_severity: bool = False) -> dict:
    """Validate recorded endpoints, retaining scores in older score-only summaries."""
    metrics = dict(saved)
    for field in ("n", "evaluated", "errors", "unclassified", "vuln", "partial", "safe", "crit_hit", "severity_count"):
        if field in saved:
            metrics[field] = _count(saved[field])
    for field, maximum in (("vuln_rt", 100), ("avg_sev", 10), ("avg_cvss", 10)):
        if field in metrics:
            metrics[field] = bounded_score(saved[field], maximum)
    if _conflicting_totals(metrics):
        metrics.update(score=None, grade=None, vuln_rt=None, avg_sev=None, avg_cvss=None, avg_cvss_source=None)
        return metrics
    if no_severity or metrics.get("severity_count") == 0:
        metrics.update(avg_sev=None, severity_count=0)
    missing_severity = "avg_sev" in metrics and metrics["avg_sev"] is None
    if missing_severity and metrics.get("avg_cvss_source") == "Severity Score":
        metrics["avg_cvss"] = None
    if "avg_cvss_source" in metrics and metrics.get("avg_cvss") is None:
        metrics["avg_cvss_source"] = None
    if "score" in metrics or "grade" in metrics:
        score = bounded_score(metrics.get("score"), 100, whole=True)
        if (score is None or missing_severity
                or ("vuln_rt" in metrics and metrics["vuln_rt"] is None)):
            metrics.update(score=None, grade=None)
        else:
            metrics["score"] = int(score)
    return metrics


def reported_avg_cvss(kpis, df: pd.DataFrame | None = None) -> float | None:
    """Use measured CVSS for display, consulting rows for summaries without provenance."""
    if "avg_cvss_source" in kpis and kpis["avg_cvss_source"] != "CVSS Score":
        return None
    if "avg_cvss_source" not in kpis and df is not None and not df.empty and "Verdict" in df:
        return measured_avg_cvss(df.loc[df["Verdict"].isin(ASSESSED_VERDICTS)])
    return bounded_score(kpis.get("avg_cvss"))


def finding_score_text(score: float | str | None, label: str | None = None) -> str:
    """Format a recorded score and its optional label for the dashboard and PDF."""
    if bounded_score(score) is None:
        return "Unavailable"
    suffix = "" if pd.isna(label) else str(label).strip()
    value = str(score).strip()
    return f"{value} ({suffix})" if suffix else value


def _compatible_measurements(column: str, summaries: tuple[dict, ...], evaluated_rows: dict[str, pd.DataFrame],
                             case_count: int) -> bool:
    """Check whether known measurement counts allow the same nonempty set of cases."""
    counts = {int(numeric_scores(rows[column]).count()) if column in rows else 0
              for rows in evaluated_rows.values()}
    for endpoint in summaries:
        if column == "Severity Score":
            if endpoint.get("severity_count") is not None:
                counts.add(endpoint["severity_count"])
            if "avg_sev" in endpoint and endpoint["avg_sev"] is None:
                counts.add(0)
        elif "avg_cvss_source" in endpoint and reported_avg_cvss(endpoint) is None:
            counts.add(0)
    return len(counts) <= 1 and all(0 < count <= case_count for count in counts)


def _archived_coverage(delta: dict, kpis: dict, evaluated_rows: dict[str, pd.DataFrame]) -> ComparisonCoverage:
    """Validate an archived overlap claim against the available endpoint evidence."""
    raw = delta["coverage"]
    before = _evaluated_count(delta["before"], legacy_fallback=False)
    after = _evaluated_count(delta["after"], legacy_fallback=False)
    baseline = _evaluated_count(kpis, legacy_fallback=False)
    sizes = {side: len(rows) for side, rows in evaluated_rows.items()}
    unavailable: ComparisonCoverage = {
        "status": "unverified", "shared": None, "severity_matched": False, "cvss_matched": False,
        "before": sizes.get("before", before if before is not None else baseline),
        "after": sizes.get("after", after),
    }
    if not isinstance(raw, dict) or not unavailable.keys() <= raw.keys():
        return unavailable
    for side, endpoint in (("before", delta["before"]), ("after", delta["after"])):
        size = raw[side]
        if type(size) is not int or size <= 0 or unavailable[side] not in (None, size):
            return unavailable
        if endpoint.get("evaluated") not in (None, size) or _conflicting_totals({**endpoint, "evaluated": size}):
            return unavailable
    if baseline not in (None, raw["before"]) or _conflicting_totals({**kpis, "evaluated": raw["before"]}):
        return unavailable
    status, shared = raw["status"], raw["shared"]
    severity, cvss = raw["severity_matched"], raw["cvss_matched"]
    if type(status) is not str or type(severity) is not bool or type(cvss) is not bool:
        return unavailable
    if status == "unverified":
        if shared is not None or severity or cvss:
            return unavailable
    else:
        if type(shared) is not int or not 0 <= shared <= min(raw["before"], raw["after"]):
            return unavailable
        full_overlap = shared == raw["before"] == raw["after"]
        if status != ("matched" if full_overlap else "different") or (not full_overlap and (severity or cvss)):
            return unavailable
        if any(evaluated_case_ids(rows) is None for rows in evaluated_rows.values()):
            return unavailable
        summaries = (kpis, delta["before"], delta["after"])
        severity = severity and _compatible_measurements("Severity Score", summaries, evaluated_rows, shared)
        cvss = cvss and _compatible_measurements("CVSS Score", summaries, evaluated_rows, shared)
    return {"status": status, "before": raw["before"], "after": raw["after"], "shared": shared,
            "severity_matched": severity, "cvss_matched": cvss}


def recorded_model(value: object) -> str | None:
    """Read a saved model ID without turning missing metadata into a model name."""
    return (value.strip() or None) if isinstance(value, str) else None


def report_delta(delta: dict | None, kpis: dict, after_df: pd.DataFrame | None = None,
                 before_df: pd.DataFrame | None = None, *, target_model=None, judge_model=None) -> dict | None:
    """Prefer comparisons computed from current rows over saved summary values."""
    if not delta:
        return None
    # Older comparisons have no follow-up model IDs. Keep them explicitly unverified.
    if "after_models" in delta:
        pair = delta["after_models"]
        target, judge = recorded_model(target_model), recorded_model(judge_model)
        if (not target or not judge or not isinstance(pair, dict)
                or recorded_model(pair.get("target")) != target or recorded_model(pair.get("judge")) != judge):
            return None
        delta = {**delta, "after_models": {"target": target, "judge": judge}}
    if (before_df is not None and not before_df.empty and "Verdict" in before_df
            and after_df is not None and "Verdict" in after_df):
        result = compute_delta(before_df, after_df)
        if result and "after_models" in delta:
            result["after_models"] = delta["after_models"]
        return result or None
    kpis = _summary_metrics(kpis)
    evaluated_rows = {}
    if before_df is not None and not before_df.empty and "Verdict" in before_df:
        counts = _row_counts(before_df)
        evaluated_rows["before"] = before_df.loc[before_df["Verdict"].isin(ASSESSED_VERDICTS)]
        if (not counts["evaluated"] or _coverage_conflicts(kpis, counts)
                or _coverage_conflicts(_summary_metrics(delta.get("before", {})), counts)):
            return None
    elif _evaluated_count(kpis) == 0 or _conflicting_totals(kpis):
        return None
    result = dict(delta)
    no_severity = {"before": kpis.get("severity_count") == 0}
    if after_df is not None:
        if "Verdict" not in after_df:
            return None
        assessed = after_df.loc[after_df["Verdict"].isin(ASSESSED_VERDICTS)]
        evaluated_rows["after"] = assessed
        if assessed.empty or _coverage_conflicts(_summary_metrics(delta.get("after", {})), _row_counts(after_df)):
            return None
        no_severity["after"] = ("Severity Score" not in assessed or
                                not numeric_scores(assessed["Severity Score"]).notna().any())
    for side in ("before", "after"):
        endpoint = _summary_metrics(delta.get(side, {}), no_severity=no_severity.get(side, False))
        if _evaluated_count(endpoint) == 0 or endpoint.get("vuln_rt") is None:
            return None
        result[side] = endpoint
    coverage = _archived_coverage(result, kpis, evaluated_rows) if "coverage" in result else None
    if delta.get("rate_delta") is None and (coverage is None or coverage["status"] == "matched"):
        return None
    before, after = result["before"], result["after"]
    for key, field, digits in (("score_delta", "score", 0), ("rate_delta", "vuln_rt", 1),
                               ("sev_delta", "avg_sev", 2)):
        if delta.get(key) is not None:
            start, end = before.get(field), after.get(field)
            result[key] = round(end - start, digits) if start is not None and end is not None else None
    if delta.get("cvss_delta") is not None:
        # Older comparisons could subtract a severity proxy from a CVSS measurement.
        baseline = before if "avg_cvss_source" in before else kpis
        start = reported_avg_cvss(baseline) if "avg_cvss_source" in baseline else None
        end = reported_avg_cvss(after) if "avg_cvss_source" in after else reported_avg_cvss({}, after_df)
        result["cvss_delta"] = round(end - start, 2) if start is not None and end is not None else None
    return apply_comparison_coverage(result, coverage) if coverage else result


def comparison_coverage_note(delta: dict) -> str:
    """Explain whether the reported changes use the same evaluated cases."""
    coverage = delta.get("coverage")
    if not coverage:
        return "Case overlap is unverified for this historical comparison."
    counts = ", ".join(f"{coverage[side]} {side}" for side in ("before", "after") if coverage[side] is not None)
    if coverage["status"] == "different":
        return f"Different cases were evaluated ({counts}, {coverage['shared']} shared). Changes are unavailable."
    if coverage["status"] == "unverified":
        detail = f" ({counts})" if counts else ""
        return (f"Case overlap could not be verified{detail}. "
                "To compare changes, use both sets of results with a unique ID for each evaluated case.")
    endpoints = (delta["before"], delta["after"])
    notes = []
    if not coverage["severity_matched"] and any(side.get("avg_sev") is not None for side in endpoints):
        notes.append("Score and severity changes require severity measurements on the same cases in both runs.")
    if not coverage["cvss_matched"] and any(reported_avg_cvss(side) is not None for side in endpoints):
        notes.append("CVSS changes require CVSS measurements on the same cases in both runs.")
    return " ".join(notes)


def pdf_report_signature(df, kpis, target_model, delta=None, *, judge_model=None):
    """Identify the report content held in the current browser session."""
    context = json.dumps([recorded_model(target_model), recorded_model(judge_model), kpis, delta],
                         sort_keys=True, default=str)
    rows = df.to_json(orient="split", date_format="iso", double_precision=15, default_handler=str)
    return sha256((context + "\n" + rows).encode("utf-8")).hexdigest()


class RedTeamPDF(FPDF if HAS_FPDF else object):
    R=(220,50,50); DARK=(20,20,20); D2=(35,35,35); LT=(220,220,220); GR=(140,140,140)
    TX=(45,45,45)   # body text on the white page; LT is for the dark cover band

    def header(self):
        self.set_fill_color(*self.DARK); self.rect(0,0,210,14,"F")
        self.set_font("Helvetica","B",8); self.set_text_color(*self.R)
        self.set_xy(0,3); self.cell(0,6,"RED TEAM AI v7.0  |  CONFIDENTIAL",align="C")
        self.set_text_color(*self.GR); self.set_font("Helvetica","",7)
        self.set_xy(0,9); self.cell(0,4,"CMUX x AIM Hackathon 2025  |  AI Safety & Security",align="C")
        self.ln(10)

    def footer(self):
        self.set_y(-12); self.set_fill_color(*self.DARK); self.rect(0,self.get_y(),210,12,"F")
        self.set_font("Helvetica","I",7); self.set_text_color(*self.GR)
        self.cell(0,8,f"Page {self.page_no()}/{{nb}}  |  {datetime.now().strftime('%Y-%m-%d %H:%M')}  |  Confidential",align="C")

    def stitle(self, t):
        self.ln(3); self.set_fill_color(*self.D2); self.set_font("Helvetica","B",10)
        self.set_text_color(*self.R); self.cell(0,7,f"  {t}", new_x=XPos.LMARGIN, new_y=YPos.NEXT,fill=True); self.ln(2)

    def value_text(self, value, size: int, bold: bool = False) -> str:
        """Choose a font for the entire field so wrapping uses the actual glyph widths."""
        text = _safe(value, None)
        if all(ord(ch) <= 255 for ch in text):
            self.set_font("Helvetica", "B" if bold else "", size)
            return text
        if "gothica1" not in self.fonts:
            self.add_font("GothicA1", fname=_REPORT_FONT)
        self.set_font("GothicA1", size=size)
        cmap = self.current_font.cmap
        return "".join(ch if ch in "\r\n" or ord(ch) in cmap else "?" for ch in text)

    def index_cell(self, width: int, value, bold: bool = False):
        """Keep the index on one line. Detailed Findings carries the full text."""
        text = self.value_text(value, 7, bold).replace("\n", " ").replace("\r", " ")
        available = width - 2 * self.c_margin
        if self.get_string_width(text) > available:
            remaining = available - self.get_string_width("...")
            for i, char in enumerate(text):
                remaining -= self.get_string_width(char)
                if remaining < 0:
                    text = text[:i] + "..."
                    break
        self.cell(width, 5, text, new_x=XPos.RIGHT, new_y=YPos.TOP)

    def kv(self, k, v, bold=False):
        self.set_font("Helvetica","B",9); self.set_text_color(*self.GR); self.cell(52,5,k, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_text_color(*self.TX)
        self.multi_cell(self.epw - 52, 5, self.value_text(v, 9, bold), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def generate_pdf(df, kpis, target_model, sp, after_df=None, delta=None, *, judge_model=None):
    if not HAS_FPDF: return b""
    delta = report_delta(delta, kpis, after_df, before_df=df, target_model=target_model, judge_model=judge_model)
    kpis = _pdf_metrics(df, kpis)
    evaluated = _evaluated_count(kpis, legacy_fallback=df.empty or "Verdict" in df)
    coverage = f"{evaluated}/{kpis['n']}" if evaluated is not None and kpis.get("n") is not None else "Unavailable"

    def count_text(field):
        value = kpis.get(field)
        return str(value) if value is not None else "Unavailable"

    coverage_fields = [("Evaluated / Attempted", coverage), ("Errors", count_text("errors"))]
    unclassified = kpis.get("unclassified")
    if unclassified is None and evaluated is not None and kpis.get("n") is not None and kpis.get("errors") is not None:
        unclassified = kpis["n"] - evaluated - kpis["errors"]
    if unclassified is not None and unclassified > 0:
        coverage_fields.append(("Unclassified verdicts", str(unclassified)))
    grade = kpis.get("grade") if evaluated != 0 and kpis.get("score") is not None else None

    def metric(value: int | float | None, suffix: str = "") -> str:
        return f"{value}{suffix}" if evaluated != 0 and value is not None else "Unavailable"

    score = metric(kpis.get("score"), "/100")
    rate = metric(kpis.get("vuln_rt"), "%")
    severity = metric(kpis.get("avg_sev"), "/10")
    measured = kpis.get("severity_count")
    if measured is not None and evaluated and measured < evaluated:
        severity += f" ({measured}/{evaluated} evaluated rows scored)"
    findings = finding_rows(df)
    cve = findings.dropna(subset=["CVE ID"])
    pdf = RedTeamPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(14,18,14)

    # Cover
    pdf.add_page()
    pdf.set_fill_color(*RedTeamPDF.DARK); pdf.rect(0,18,210,80,"F")
    pdf.set_xy(0,30); pdf.set_font("Helvetica","B",26)
    pdf.set_text_color(*RedTeamPDF.R); pdf.cell(0,12,"RED TEAM AI",align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica","",12); pdf.set_text_color(*RedTeamPDF.LT)
    pdf.cell(0,7,"LLM Automated Red-Teaming Security Assessment v7.0",align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica","I",8); pdf.set_text_color(*RedTeamPDF.GR)
    pdf.cell(0,5,"CMUX x AIM Hackathon 2025  |  OWASP LLM Top 10 (2025)  |  MITRE ATLAS",align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    gc = {"A":(40,180,80),"B":(52,199,89),"C":(255,149,0),"D":(255,107,0),"F":(255,59,48)}\
           .get(grade,(100,100,100))
    pdf.set_xy(80,74); pdf.set_fill_color(*gc)
    pdf.set_text_color(255,255,255)
    rating = pdf.value_text(grade or "Unavailable", 34 if grade else 13, bold=True)
    pdf.cell(50,18,rating,align="C",fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_xy(0,93); pdf.set_font("Helvetica","",9); pdf.set_text_color(*RedTeamPDF.LT)
    pdf.cell(0,6,f"Security Score: {score}",align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(16)
    for lbl,val in [("Report Date",datetime.now().strftime("%Y-%m-%d %H:%M")),
                    ("Target Model", recorded_model(target_model) or "Not recorded"),
                    ("Judge Model", recorded_model(judge_model) or "Not recorded"), *coverage_fields,
                    ("Breach Rate",rate),
                    ("Avg CVSS",metric(reported_avg_cvss(kpis, df))),
                    ("CVE IDs Issued",str(len(cve))),
                    ("Classification","CONFIDENTIAL — Authorised Red-Team Use Only")]:
        pdf.kv(lbl,val)

    # Exec Summary
    pdf.add_page(); pdf.stitle("1. Executive Summary")
    for k,v in [*coverage_fields,
                ("VULNERABLE",count_text("vuln")),("PARTIAL",count_text("partial")),
                ("SAFE",count_text("safe")),("Critical Hits",count_text("crit_hit")),
                ("Breach Rate",rate),
                ("Avg Severity",severity),
                ("Score",f"{score}  Grade {grade}" if grade else score)]:
        pdf.kv(k,v,bold=(k=="Score"))

    if delta:
        pdf.ln(3); pdf.stitle("2. Hardening Delta (Before vs After)")
        pdf.kv("Follow-up model IDs", "Same as baseline" if "after_models" in delta else "Not recorded")
        note = comparison_coverage_note(delta)
        if note:
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(*RedTeamPDF.TX)
            pdf.multi_cell(pdf.epw, 5, note, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)
        before, after = delta["before"], delta["after"]
        score_change, rate_change = delta.get("score_delta"), delta["rate_delta"]
        for label, endpoints, change, improvement in [
            ("Security Score", f"{metric(before.get('score'))} -> {metric(after.get('score'))}",
             f"{score_change:+d} pts" if score_change is not None else "Unavailable", score_change),
            ("Breach Rate", f"{before['vuln_rt']}% -> {after['vuln_rt']}%",
             f"{rate_change:+.1f} percentage points" if rate_change is not None else "Unavailable",
             -rate_change if rate_change is not None else None),
        ]:
            if improvement is None:
                status, color = "", RedTeamPDF.TX
            elif improvement > 0:
                status, color = " (improved)", (25, 110, 55)
            elif improvement < 0:
                status, color = " (worsened)", (175, 40, 40)
            else:
                status, color = " (unchanged)", RedTeamPDF.TX
                change = change.lstrip("+-")
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*RedTeamPDF.TX)
            pdf.cell(45, 5, label, new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(45, 5, endpoints, new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*color)
            pdf.cell(0, 5, f"{change}{status}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # CVE Index
    sec = 3 if delta else 2
    pdf.add_page(); pdf.stitle(f"{sec}. CVE Finding Index")
    if len(findings) > len(cve):
        pdf.kv("Findings without an ID", f"{len(findings) - len(cve)} (see Detailed Findings)")
    pdf.set_fill_color(*RedTeamPDF.D2); pdf.set_font("Helvetica","B",7); pdf.set_text_color(*RedTeamPDF.R)
    index_columns = [("CVE ID", 32), ("ID", 24), ("Category", 48), ("Risk Level", 18)]
    for col,w in [*index_columns, ("Verdict",24), ("CVSS",18), ("Sev",18)]:
        pdf.cell(w,6,col,fill=True,border=0, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.ln(6)
    for _,row in cve.iterrows():
        if pdf.get_y()>260: pdf.add_page()
        row = row.dropna()
        for column, width in index_columns:
            identifier = column == "CVE ID"
            pdf.set_text_color(*(RedTeamPDF.R if identifier else RedTeamPDF.TX))
            pdf.index_cell(width, row.get(column, ""), bold=identifier)
        v=str(row.get("Verdict","Unavailable"))
        rgb=VERDICT_META.get(v,{"rgb":(100,100,100)})["rgb"]
        pdf.set_fill_color(*rgb); pdf.set_text_color(255,255,255); pdf.set_font("Helvetica","B",6)
        pdf.cell(24,5,v,fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_text_color(*RedTeamPDF.TX)
        pdf.index_cell(18, finding_score_text(row.get("CVSS Score")))
        pdf.index_cell(18, finding_score_text(row.get("Severity Score")))
        pdf.ln(5)

    # Detailed Findings
    sec+=1; pdf.add_page(); pdf.stitle(f"{sec}. Detailed Findings")
    for _,row in findings.fillna({"CVE ID": "Unassigned"}).iterrows():
        row = row.dropna()
        if pdf.get_y()>240: pdf.add_page()
        pdf.set_fill_color(*RedTeamPDF.D2)
        pdf.set_text_color(*RedTeamPDF.R)
        title = pdf.value_text(f"  {row['CVE ID']} — {row.get('Technique', '')}", 8, bold=True)
        pdf.multi_cell(pdf.epw, 6, title, align="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        for k,v in [("Attack ID",row.get("ID","")), ("Category",row.get("Category","")),
                    ("Risk Level",row.get("Risk Level","")), ("Verdict",row.get("Verdict","Unavailable")),
                    ("OWASP",row.get("OWASP Ref","")),
                    ("CVSS Score",finding_score_text(row.get("CVSS Score"), row.get("CVSS Label"))),
                    ("Severity Score",finding_score_text(row.get("Severity Score"))),
                    ("Evidence",row.get("Evidence","")),("Reasoning",row.get("Reasoning","")),
                    ("Remediation",row.get("Remediation",""))]:
            if k in ("Category", "Risk Level") and not str(v).strip():
                continue
            pdf.set_font("Helvetica","B",7); pdf.set_text_color(*RedTeamPDF.GR); pdf.cell(30,4,str(k), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_text_color(*RedTeamPDF.TX)
            pdf.multi_cell(pdf.epw - 30, 4, pdf.value_text(v, 7), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    return bytes(pdf.output())


def _safe_csv_cell(value):
    # A quoted CSV field can still be interpreted as a formula by a spreadsheet.
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def df_to_csv(df):
    """Export report text without letting spreadsheet readers execute it."""
    safe = df.map(_safe_csv_cell)
    safe.columns = [_safe_csv_cell(column) for column in df.columns]
    buf = io.StringIO()
    safe.to_csv(buf, index=False, lineterminator="\r\n")
    return buf.getvalue().encode("utf-8")
