"""Build the Arabic thesis chapter and seminar deck from verified final tables.

Run with the Codex bundled Python (python-docx and python-pptx). The historical
PowerPoint is loaded as the theme/master source; its original file is untouched.
"""
from __future__ import annotations

import csv
import html
from collections import defaultdict
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt as PptPt

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "final_research"
OUT = ROOT / "results" / "final_rsu8_hrw_campaign"
TEMPLATE = Path(r"C:\Users\reemg\OneDrive\Desktop\master\6\7\VPUFT_Final_Defense_Original_Template_FINAL(1).pptx")


def rtl(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    prop = paragraph._p.get_or_add_pPr()
    bidi = OxmlElement("w:bidi")
    bidi.set(qn("w:val"), "1")
    prop.append(bidi)
    for run in paragraph.runs:
        run.font.name = "Arial"
        rpr = run._r.get_or_add_rPr()
        marker = OxmlElement("w:rtl")
        marker.set(qn("w:val"), "1")
        rpr.append(marker)


def chapter_docx(markdown: str):
    doc = Document()
    section = doc.sections[0]
    section.page_width = Cm(21)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.2)
    section.bottom_margin = Cm(2.2)
    section.left_margin = Cm(2.1)
    section.right_margin = Cm(2.1)
    for style_name in ("Normal", "Title", "Heading 1", "Heading 2"):
        style = doc.styles[style_name]
        style.font.name = "Arial"
        style.font.size = Pt(11 if style_name == "Normal" else 17 if style_name == "Title" else 14 if style_name == "Heading 1" else 12)
    doc.styles["Normal"].paragraph_format.space_after = Pt(6)
    lines = markdown.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue
        if line.startswith("| ") and i + 1 < len(lines) and lines[i + 1].startswith("| ---"):
            table_rows = []
            while i < len(lines) and lines[i].startswith("| "):
                if not lines[i].startswith("| ---"):
                    table_rows.append([x.strip() for x in lines[i].strip().strip("|").split("|")])
                i += 1
            if not table_rows:
                continue
            width = len(table_rows[0])
            # A 12-column metrics table is unreadable on portrait A4. Repeat
            # its architecture key in adjacent six-column native Word tables.
            chunks = [[0] + list(range(start, min(start + 5, width))) for start in range(1, width, 5)] if width > 8 else [list(range(width))]
            for indexes in chunks:
                table = doc.add_table(rows=0, cols=len(indexes))
                table.alignment = WD_TABLE_ALIGNMENT.CENTER
                table.style = "Table Grid"
                tblpr = table._tbl.tblPr
                bidi = OxmlElement("w:bidiVisual")
                bidi.set(qn("w:val"), "1")
                tblpr.append(bidi)
                for source_row in table_rows:
                    cells = table.add_row().cells
                    for j, column in enumerate(indexes):
                        cells[j].text = source_row[column]
                        for paragraph in cells[j].paragraphs:
                            rtl(paragraph)
                            for run in paragraph.runs:
                                run.font.size = Pt(8.5 if len(indexes) > 5 else 9)
                if len(chunks) > 1:
                    doc.add_paragraph("")
            continue
        if line.startswith("# "):
            p = doc.add_paragraph(line[2:], style="Title")
        elif line.startswith("## "):
            p = doc.add_paragraph(line[3:], style="Heading 1")
        elif line.startswith("### "):
            p = doc.add_paragraph(line[4:], style="Heading 2")
        elif line.startswith("- "):
            p = doc.add_paragraph(line[2:], style="List Bullet")
        else:
            p = doc.add_paragraph(line.replace("`", ""))
        rtl(p)
        i += 1
    target = DOCS / "VPUFT_Final_Chapter5_AR.docx"
    doc.save(target)
    check = Document(target)
    if len(check.paragraphs) < 15 or len(check.tables) < 5:
        raise ValueError("Chapter DOCX structure incomplete")
    return target


def chapter_html(markdown: str):
    parts = []
    lines = markdown.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue
        if line.startswith("| ") and i + 1 < len(lines) and lines[i+1].startswith("| ---"):
            data = []
            while i < len(lines) and lines[i].startswith("| "):
                if not lines[i].startswith("| ---"):
                    data.append([html.escape(x.strip()) for x in lines[i].strip().strip("|").split("|")])
                i += 1
            parts.append("<table><thead><tr>" + "".join(f"<th>{x}</th>" for x in data[0]) + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{x}</td>" for x in row) + "</tr>" for row in data[1:]) + "</tbody></table>")
            continue
        if line.startswith("# "):
            parts.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            parts.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("### "):
            parts.append(f"<h3>{html.escape(line[4:])}</h3>")
        elif line.startswith("- "):
            parts.append(f"<p>• {html.escape(line[2:])}</p>")
        else:
            parts.append(f"<p>{html.escape(line.replace('`', ''))}</p>")
        i += 1
    css = "@page{size:A4;margin:18mm}body{font-family:Arial,'Segoe UI',sans-serif;direction:rtl;color:#17283b;line-height:1.55;font-size:11pt}h1{font-size:20pt;color:#12375a}h2{font-size:15pt;color:#12375a;page-break-after:avoid}h3{font-size:12pt;color:#12375a}table{border-collapse:collapse;width:100%;table-layout:fixed;margin:12px 0;font-size:7pt;page-break-inside:auto}tr{page-break-inside:avoid}td,th{border:1px solid #aebdcb;padding:3px;text-align:right;overflow-wrap:anywhere;word-break:break-word}th{background:#e8f0f7}p{margin:0 0 8px}"
    target = DOCS / "VPUFT_Final_Chapter5_AR_print.html"
    target.write_text('<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>V-PUFT — الفصل الخامس</title><style>'+css+'</style></head><body>'+'\n'.join(parts)+'</body></html>', encoding="utf-8")
    return target


def add_text(slide, x, y, w, h, text, size=20, bold=False, color=RGBColor(17, 47, 76)):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = shape.text_frame
    frame.word_wrap = True
    p = frame.paragraphs[0]
    p.text = text
    p.alignment = PP_ALIGN.RIGHT
    p._p.get_or_add_pPr().set("rtl", "1")
    p.font.name = "Arial"
    p.font.size = PptPt(size)
    p.font.bold = bold
    p.font.color.rgb = color
    return shape


def add_slide(prs, title, bullets, note):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    # The historical master has a full-width image band in the upper 1.2 in.
    # Keep authored evidence below it so the original design stays legible.
    add_text(slide, .45, 1.38, 9.0, .6, title, 26, True)
    x, y = .6, 2.12
    for bullet in bullets:
        add_text(slide, x, y, 8.8, .72, bullet, 18)
        y += .88
    add_text(slide, .6, 5.25, 8.8, .25, note, 8, False, RGBColor(70, 83, 98))
    return slide


def seminar_deck():
    if not TEMPLATE.exists():
        raise FileNotFoundError(f"Historical seminar design source unavailable: {TEMPLATE}")
    prs = Presentation(TEMPLATE)
    source_slide_count = len(prs.slides)
    ids = prs.slides._sldIdLst
    for slide_id in list(ids):
        prs.part.drop_rel(slide_id.rId)
        ids.remove(slide_id)
    if len(prs.slides) != 0:
        raise ValueError("Could not clear template content")
    with (OUT / "FINAL_ARCHITECTURE_SUMMARY.csv").open(encoding="utf-8", newline="") as handle:
        all_arch = {r["architecture"]: r for r in csv.DictReader(handle) if r["density"] == "all"}
    with (OUT / "FINAL_COORDINATOR_RECOVERY.csv").open(encoding="utf-8", newline="") as handle:
        rec = list(csv.DictReader(handle))
    a1, a2 = all_arch["A1"], all_arch["A2"]
    cover = prs.slides.add_slide(prs.slide_layouts[0])
    if cover.shapes.title:
        cover.shapes.title.text = "V-PUFT مع تنسيق الأدلة HRW-PS"
    else:
        add_text(cover, .6, 1.0, 8.8, 1.4, "V-PUFT مع تنسيق الأدلة HRW-PS", 32, True)
    add_text(cover, .7, 3.4, 8.5, 1.0, "نتائج البحث النهائي — السيناريو الخامس C8\nDataset C، 582 خلية موثقة", 20)
    add_slide(prs, "سؤال البحث", ["هل يغيّر اختيار المنسق HRW والتعافي الاحتياطي أمن V-PUFT وتكلفة الاتصال؟", "المقارنة: A0 مركزية، A1 موزعة أصلية، A2 موزعة HRW-PS.", "ثبات الأدلة وMethod B وC8 والخمسة متحققين والنصاب 4/5."], "المرجع: MASTER_PLAN.md؛ CAMPAIGN_SPEC.json")
    add_slide(prs, "المصفوفة التجريبية", ["50 أثراً خاماً مشتركاً: خمس كثافات × عشر بذور.", "150 خلية أساسية، 48 أعطالاً، 384 حساسية.", "العوامل الستة كاملة؛ حساسية الهامش 96/96 خلية."], "المرجع: FINAL_CELL_VERIFICATION.json؛ FINAL_SENSITIVITY_AGGREGATES.csv")
    add_slide(prs, "تنسيق HRW-PS", ["ترتيب حتمي لخمس وحدات تحقق حسب SubjectID وValidatorID.", "المنسق الأول يجمع الأدلة؛ الاحتياطي لا يجمع في الحالة الطبيعية.", "التعافي تفاعلي بعد فشل التسليم أو غياب التقدم، دون تغيير الأدلة الموقعة."], "المرجع: FINAL_HRW_PS_SPECIFICATION.md")
    add_slide(prs, "الأمن في التشغيل الطبيعي", [f"A1 وA2: TP={a2['TP']}، FP={a2['FP']}، TN={a2['TN']}، FN={a2['FN']}.", f"الاستدعاء المجمع Method B: {100*float(a2['pooled_recall']):.2f}% لكليهما.", "تطابق المصفوفة في هذه الآثار لا يثبت تكافؤاً عاماً."], "المرجع: FINAL_ARCHITECTURE_SUMMARY.csv؛ FINAL_PAIRED_COMPARISONS.csv")
    add_slide(prs, "تكلفة الاتصال", [f"A1: {float(a1['mean_seed_messages_per_decision']):.2f} رسالة/حالة.", f"A2: {float(a2['mean_seed_messages_per_decision']):.2f} رسالة/حالة.", "تشمل المحاولات الإسقاط وإعادة الإرسال؛ لا تدعم النتائج ادعاء خفض الاتصالات."], "المرجع: FINAL_COMMUNICATION_BREAKDOWN.csv")
    add_slide(prs, "الأعطال والتعافي", ["اختُبرت ثلاثة ملفات: تعطل وظيفة المنسق، الإقرار ثم التوقف، وتأخر عابر.", "نشط التعافي في A2، لكن متوسط استدعاء Method B كان أدنى من A1 في كل ملف.", "توافر القرار بعد QE لا يلغي حالات الفشل قبل QE."], "المرجع: FINAL_COORDINATOR_RECOVERY.csv؛ FINAL_DECISION_AVAILABILITY.csv")
    add_slide(prs, "حساسية هامش القرار", ["أربع إزاحات مشتركة: −0.10، −0.05، +0.05، +0.10.", "شملت السياسات السبع Replay وCertificate Tamper؛ benign بقيت 0.50.", "ارتفاع الهامش خفّض الاستدعاء في بعض الخلايا؛ لم تُعدّل العتبات الأساسية."], "المرجع: FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv؛ FINAL_SENSITIVITY_AGGREGATES.csv")
    add_slide(prs, "حساسية العوامل الستة", ["الحداثة، المصادر المطلوبة، PDR، هامش القرار، مهلة التعافي، أوزان الأدلة.", "كل عامل غُيّر منفرداً مع تثبيت غيره.", "384 خلية حساسية إضافية موثقة، دون إعادة معايرة الأوزان."], "المرجع: FINAL_SENSITIVITY_SUMMARY.csv")
    add_slide(prs, "حدود الاستنتاج", ["HRW خوارزمية منشورة سابقاً؛ المساهمة هي دمجها وتقييمها.", "قد يخفي منسق خبيث الأدلة رغم إقرار الاستلام.", "آلية الحسم الواحدة في المحاكي ليست برهاناً لبروتوكول قفل بيزنطي إنتاجي."], "المرجع: CLAIMS_AND_LIMITATIONS.md؛ DOI 10.1109/90.663936")
    add_slide(prs, "الخلاصة", ["اكتملت 582/582 خلية وجميع العوامل الستة وفحوص SHA-256.", "تساوت A1 وA2 في أمن المصفوفة الأساسية على الآثار المختبرة.", "تكلفة الاتصال أعلى في A2؛ ونتائج الأعطال تحدّ من ادعاء تحسين التوافر."], "المرجع: FINAL_PROVENANCE_MANIFEST.json")
    target = DOCS / "VPUFT_Final_Seminar.pptx"
    prs.save(target)
    check = Presentation(target)
    if len(check.slides) != 11 or len(check.slide_masters) < 1:
        raise ValueError("Seminar PPTX validation failed")
    return target, source_slide_count


def main():
    markdown = (DOCS / "VPUFT_Final_Chapter5_AR.md").read_text(encoding="utf-8")
    docx = chapter_docx(markdown)
    printable = chapter_html(markdown)
    pptx, source_slides = seminar_deck()
    print(f"PASS: {docx.name}, {printable.name}, {pptx.name}; historical source deck had {source_slides} slides")


if __name__ == "__main__":
    main()
