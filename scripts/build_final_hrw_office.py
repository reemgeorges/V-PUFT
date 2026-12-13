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
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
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
                for row_index, source_row in enumerate(table_rows):
                    new_row = table.add_row()
                    cells = new_row.cells
                    row_props = new_row._tr.get_or_add_trPr()
                    row_props.append(OxmlElement("w:cantSplit"))
                    if row_index == 0:
                        row_props.append(OxmlElement("w:tblHeader"))
                    for j, column in enumerate(indexes):
                        cells[j].text = source_row[column]
                        for paragraph in cells[j].paragraphs:
                            rtl(paragraph)
                            if row_index == 0:
                                paragraph.paragraph_format.keep_with_next = True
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
        if line.startswith(("# ", "## ", "### ")):
            p.paragraph_format.keep_with_next = True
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


def add_text(slide, x, y, w, h, text, size=20, bold=False,
             color=RGBColor(17, 47, 76), rtl_text=True):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = shape.text_frame
    frame.word_wrap = True
    p = frame.paragraphs[0]
    p.text = text
    p.alignment = PP_ALIGN.RIGHT if rtl_text else PP_ALIGN.LEFT
    if rtl_text:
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
    add_text(slide, .6, 5.25, 8.8, .25, note, 8, False,
             RGBColor(70, 83, 98), rtl_text=False)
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
        cover.shapes.title.text = "تنسيق الأدلة بمنسق أول واحتياطي"
    else:
        add_text(cover, .6, 1.0, 8.8, 1.4, "تنسيق الأدلة بمنسق أول واحتياطي", 32, True)
    add_text(cover, .7, 3.5, 8.5, 1.1,
             "نتائج البحث النهائي في الدوار الحضري\n582 موضعاً: 324 مرجعياً و258 مصححاً", 20)
    add_text(cover, .7, 4.65, 8.5, .5, "V-PUFT / HRW-PS", 18,
             rtl_text=False)
    add_slide(prs, "سؤال البحث", ["هل يغيّر اختيار المنسق والتعافي الاحتياطي الأمان وتكلفة الاتصال؟",
                                    "المقارنة: النموذج المركزي، والموزع الأصلي، والموزع المقترح.",
                                    "الأدلة ثابتة؛ خمسة متحققين ونصاب أربعة من خمسة."],
              "Source: MASTER_PLAN.md; CAMPAIGN_SPEC.json")
    add_slide(prs, "المصفوفة التجريبية", ["خمسون أثراً خاماً مشتركاً: خمس كثافات وعشر بذور.",
                                           "170 نتيجة مركزية و154 موزعة مرجعية، مع 258 نتيجة مصححة.",
                                           "العوامل الستة كاملة؛ حساسية الهامش 96 موضعاً."],
              "Source: FINAL_CELL_VERIFICATION.json; FINAL_SENSITIVITY_AGGREGATES.csv")
    add_slide(prs, "تنسيق المنسق الأول والاحتياطي", ["ترتيب حتمي لخمس وحدات تحقق حسب هوية الشهادة والمتحقق.",
                                                     "المنسق الأول يجمع الأدلة؛ الاحتياطي لا يجمع طبيعياً.",
                                                     "إقرار الاستلام يحمل إشارة تقدم فعلية؛ يبقى التعافي عند غيابها."],
              "Source: FINAL_HRW_CLOSURE_EXECUTION.md")
    add_slide(prs, "الأمن في التشغيل الطبيعي", [f"في النموذجين الموزعين: {a2['TP']} كشفاً صحيحاً و{a2['FP']} سحباً خاطئاً.",
                                               f"{a2['TN']} حالة سليمة و{a2['FN']} حالة خبيثة فائتة.",
                                               f"الاستدعاء المجمع {100*float(a2['pooled_recall']):.2f}% لكليهما على الآثار المختبرة."],
              "Source: FINAL_ARCHITECTURE_SUMMARY.csv; FINAL_PAIRED_COMPARISONS.csv")
    add_slide(prs, "تكلفة الاتصال", [f"النموذج الموزع الأصلي: {float(a1['mean_seed_messages_per_decision']):.2f} رسالة لكل حالة.",
                                     f"النموذج المقترح: {float(a2['mean_seed_messages_per_decision']):.2f} رسالة، مقابل 45.48 سابقاً.",
                                     "انخفضت استعلامات الحالة، لكن نقل الدليل البعيد يبقي التكلفة أعلى."],
              "Source: FINAL_COMMUNICATION_BREAKDOWN.csv")
    add_slide(prs, "الأعطال والتعافي", ["اختُبر تعطل وظيفة المنسق، والإقرار ثم التوقف، وتأخر عابر.",
                                      "الاستدعاء أعلى قليلاً من المرجع في التعطل والتوقف، وأدنى في التأخير.",
                                      "قيست نتيجة كل تعافٍ؛ خسائر ما قبل التأهيل منفصلة عن توافر القرار."],
              "Source: FINAL_RECOVERY_ACTIVATIONS.csv; FINAL_DECISION_AVAILABILITY.csv")
    add_slide(prs, "حساسية هامش القرار", ["أربع إزاحات مشتركة: ناقص عُشر، ناقص نصف عُشر، وزيادتان مماثلتان.",
                                          "شملت السياسات السبع هجوم إعادة التشغيل وتغيير الشهادة.",
                                          "بقي هامش الحالات السليمة عند 0.50؛ لم تتغير العتبات الأساسية."],
              "Source: FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv; FINAL_SENSITIVITY_AGGREGATES.csv")
    add_slide(prs, "حساسية العوامل الستة", ["الحداثة، المصادر المطلوبة، تسليم الحزم، الهامش، مهلة التعافي، والأوزان.",
                                           "تغير كل عامل منفرداً مع تثبيت غيره.",
                                           "384 موضع حساسية إضافياً، دون إعادة معايرة الأوزان."],
              "Source: FINAL_SENSITIVITY_SUMMARY.csv")
    add_slide(prs, "حدود الاستنتاج", ["خوارزمية ترتيب المنسق منشورة سابقاً؛ المساهمة هي دمجها وتقييمها.",
                                      "قد يخفي منسق خبيث الأدلة رغم الإقرار بالاستلام.",
                                      "الحسم الواحد في المحاكي ليس برهان قفل بيزنطياً إنتاجياً."],
              "Source: CLAIMS_AND_LIMITATIONS.md; DOI 10.1109/90.663936")
    add_slide(prs, "الخلاصة", ["اكتمل بيان 582 موضعاً: 324 مرجعياً و258 نتيجة مصححة.",
                                    "تساوى النموذجان الموزعان في أمن المصفوفة الأساسية المختبرة.",
                                    "تنسيق المنسق الأول والاحتياطي هو المقترح مع تكلفة وحدود معلنتين."],
              "Source: FINAL_PROVENANCE_MANIFEST.json")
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
