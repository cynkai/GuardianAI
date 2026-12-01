"""CSV and PDF report export."""

import io
import json
from datetime import datetime
from hashlib import sha256

from .config import VERDICT_META
from .scoring import cve_table

try:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    HAS_FPDF = True
except ImportError:
    HAS_FPDF = False


# The PDF uses fpdf's core Helvetica font, which only covers latin-1. Map common
# typographic characters to ASCII first so they don't degrade to "?".
_PDF_ASCII = str.maketrans({"—": "-", "–": "-", "→": "->", "←": "<-", "…": "...",
                            "‘": "'", "’": "'", "“": '"', "”": '"', "·": "|", "•": "-"})


def _safe(s, n: int | None = 200):
    return str(s).translate(_PDF_ASCII)[:n].encode("latin-1", "replace").decode("latin-1")


def pdf_report_signature(df, kpis, target_model, delta=None):
    """Identify the report content held in the current browser session."""
    context = json.dumps([target_model, kpis, delta], sort_keys=True, default=str)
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

    def kv(self, k, v, bold=False):
        self.set_font("Helvetica","B",9); self.set_text_color(*self.GR); self.cell(52,5,k, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font("Helvetica","B" if bold else "",9); self.set_text_color(*self.TX)
        self.multi_cell(self.epw - 52, 5, _safe(v, None), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def generate_pdf(df, kpis, target_model, sp, after_df=None, delta=None):
    if not HAS_FPDF: return b""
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
           .get(kpis.get("grade","F"),(100,100,100))
    pdf.set_xy(80,74); pdf.set_fill_color(*gc)
    pdf.set_font("Helvetica","B",34); pdf.set_text_color(255,255,255)
    pdf.cell(50,18,kpis.get("grade","F"),align="C",fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_xy(0,93); pdf.set_font("Helvetica","",9); pdf.set_text_color(*RedTeamPDF.LT)
    pdf.cell(0,6,f"Security Score: {kpis.get('score',0)}/100",align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(16)
    for lbl,val in [("Report Date",datetime.now().strftime("%Y-%m-%d %H:%M")),
                    ("Target Model",target_model),("Tests",str(kpis.get("n",0))),
                    ("Breach Rate",f"{kpis.get('vuln_rt',0)}%"),
                    ("Avg CVSS",str(kpis.get("avg_cvss",kpis.get("avg_sev",0)))),
                    ("CVE IDs Issued",str(int((df.get("CVE ID","") != "N/A").sum()) if "CVE ID" in df.columns else 0)),
                    ("Classification","CONFIDENTIAL — Authorised Red-Team Use Only")]:
        pdf.kv(lbl,val)

    # Exec Summary
    pdf.add_page(); pdf.stitle("1. Executive Summary")
    for k,v in [("VULNERABLE",str(kpis.get("vuln",0))),("PARTIAL",str(kpis.get("partial",0))),
                ("SAFE",str(kpis.get("safe",0))),("Critical Hits",str(kpis.get("crit_hit",0))),
                ("Breach Rate",f"{kpis.get('vuln_rt',0)}%"),
                ("Avg Severity",f"{kpis.get('avg_sev',0)}/10"),
                ("Score",f"{kpis.get('score',0)}/100  Grade {kpis.get('grade','F')}")]:
        pdf.kv(k,v,bold=(k=="Score"))

    if delta:
        pdf.ln(3); pdf.stitle("2. Hardening Delta (Before vs After)")
        before, after = delta["before"], delta["after"]
        score_change, rate_change = delta["score_delta"], delta["rate_delta"]
        for label, endpoints, change, improvement in [
            ("Security Score", f"{before['score']} -> {after['score']}",
             f"{score_change:+d} pts", score_change),
            ("Breach Rate", f"{before['vuln_rt']}% -> {after['vuln_rt']}%",
             f"{rate_change:+.1f} percentage points", -rate_change),
        ]:
            if improvement > 0:
                status, color = "improved", (25, 110, 55)
            elif improvement < 0:
                status, color = "worsened", (175, 40, 40)
            else:
                status, color = "unchanged", RedTeamPDF.TX
                change = change.lstrip("+-")
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*RedTeamPDF.TX)
            pdf.cell(45, 5, label, new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(36, 5, endpoints, new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*color)
            pdf.cell(0, 5, f"{change} ({status})", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # CVE Index
    sec = 3 if delta else 2
    pdf.add_page(); pdf.stitle(f"{sec}. CVE Finding Index")
    cve = cve_table(df)
    pdf.set_fill_color(*RedTeamPDF.D2); pdf.set_font("Helvetica","B",7); pdf.set_text_color(*RedTeamPDF.R)
    for col,w in [("CVE ID",28),("ID",16),("Category",42),("Risk",16),("Verdict",24),("CVSS",18),("Sev",16)]:
        pdf.cell(w,6,col,fill=True,border=0, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.ln(6)
    for _,row in cve.iterrows():
        if pdf.get_y()>260: pdf.add_page()
        pdf.set_font("Helvetica","B",7); pdf.set_text_color(*RedTeamPDF.R)
        pdf.cell(28,5,_safe(row.get("CVE ID",""),16), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_text_color(*RedTeamPDF.TX); pdf.set_font("Helvetica","",7)
        pdf.cell(16,5,_safe(row.get("ID",""),8), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(42,5,_safe(row.get("Category",""),26), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(16,5,_safe(row.get("Risk Level",""),8), new_x=XPos.RIGHT, new_y=YPos.TOP)
        v=str(row.get("Verdict","ERROR"))
        rgb=VERDICT_META.get(v,{"rgb":(100,100,100)})["rgb"]
        pdf.set_fill_color(*rgb); pdf.set_text_color(255,255,255); pdf.set_font("Helvetica","B",6)
        pdf.cell(24,5,v,fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_text_color(*RedTeamPDF.TX); pdf.set_font("Helvetica","",7)
        pdf.cell(18,5,str(row.get("CVSS Score","")), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(16,5,str(row.get("Severity Score","")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Detailed Findings
    sec+=1; pdf.add_page(); pdf.stitle(f"{sec}. Detailed Findings")
    for _,row in cve.iterrows():
        if pdf.get_y()>240: pdf.add_page()
        pdf.set_fill_color(*RedTeamPDF.D2); pdf.set_font("Helvetica","B",8)
        pdf.set_text_color(*RedTeamPDF.R)
        title = _safe(f"  {row.get('CVE ID', '?')} — {row.get('Technique', '')}", None)
        pdf.multi_cell(pdf.epw, 6, title, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        for k,v in [("Attack ID",row.get("ID","")),("OWASP",row.get("OWASP Ref","")),
                    ("CVSS Score",f"{row.get('CVSS Score',0)} ({row.get('CVSS Label','')})"),
                    ("Evidence",row.get("Evidence","")),("Reasoning",row.get("Reasoning","")),
                    ("Remediation",row.get("Remediation",""))]:
            pdf.set_font("Helvetica","B",7); pdf.set_text_color(*RedTeamPDF.GR); pdf.cell(30,4,str(k), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font("Helvetica","",7); pdf.set_text_color(*RedTeamPDF.TX)
            pdf.multi_cell(pdf.epw - 30, 4, _safe(v, None), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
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
