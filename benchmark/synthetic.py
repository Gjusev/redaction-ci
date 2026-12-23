"""Generate PDFs with known answers: hidden badly, hidden well, or not hidden at all.

    python benchmark/synthetic.py OUTDIR [N_PER_KIND]

Same seed, same documents. File names carry the answer: leak__<kind>__<n>.pdf or clean__<kind>__<n>.pdf
"""
import random
import sys
from pathlib import Path

import pymupdf

FIRST = "Alex Robin Sam Kim Jamie Toni Chris Dana Jules Noa".split()
LAST = "Example Muster Sample Beispiel Specimen Placeholder Testmann Demo".split()
BEFORE = ["Paid to", "The witness", "Tenant:", "According to the file,", "On Monday the auditor met", "Contact person"]
AFTER = ["about the open invoice.", "in the second meeting.", "as agreed in the contract.", "before the deadline.", ""]
FONTS = ["helv", "tiro", "cour", "hebo"]
BLACK = (0, 0, 0)


def page_with_secret(rng, **text_options):
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    font, size = rng.choice(FONTS), rng.choice([9, 10, 11, 12, 14])
    secret = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
    lines = [f"{rng.choice(BEFORE)} {rng.choice(['the client', 'a colleague'])} {rng.choice(AFTER)}" for _ in range(12)]
    row = rng.randrange(2, 10)
    lines[row] = f"{rng.choice(BEFORE)} {secret} {rng.choice(AFTER)}"
    for i, line in enumerate(lines):
        page.insert_text((60, 100 + i * size * 1.6), line, fontsize=size, fontname=font, **text_options)
    return doc, page, page.search_for(secret)[0], (lines, font, size)


def scanned(rng, page, dpi=None):
    doc = pymupdf.open()
    out = doc.new_page(width=595, height=842)
    pix = page.get_pixmap(dpi=dpi or rng.choice([100, 150, 200]), colorspace=pymupdf.csGRAY)
    out.insert_image(out.rect, stream=pix.tobytes("jpg", jpg_quality=rng.choice([70, 85, 95])))
    return doc, out


def grow(rect, rng):
    return rect + (-rng.uniform(0, 2), -rng.uniform(0, 1), rng.uniform(0, 2), rng.uniform(0, 1))


def ink(page, r, width, color):
    y = (r.y0 + r.y1) / 2
    annot = page.add_ink_annot([[(r.x0 + width / 4, y), (r.x1 - width / 4, y)]])
    annot.set_colors(stroke=color)
    annot.set_border(width=width)
    annot.update()


# --- hidden badly: the content is still in the file ---
def box(rng):
    doc, page, r, _ = page_with_secret(rng)
    page.draw_rect(grow(r, rng), fill=(rng.uniform(0, 0.3),) * 3, color=None)
    return doc


def black_highlight(rng):
    doc, page, r, (lines, font, size) = page_with_secret(rng)
    clean = pymupdf.open()
    page2 = clean.new_page(width=595, height=842)
    page2.draw_rect(r, fill=BLACK, color=None)
    for i, line in enumerate(lines):
        page2.insert_text((60, 100 + i * size * 1.6), line, fontsize=size, fontname=font)
    return clean


def rect_annotation(rng):
    doc, page, r, _ = page_with_secret(rng)
    annot = page.add_rect_annot(grow(r, rng))
    annot.set_colors(stroke=BLACK, fill=BLACK)
    annot.update()
    return doc


def pen_annotation(rng):
    doc, page, r, _ = page_with_secret(rng)
    ink(page, r, r.height + 3, BLACK)
    return doc


def thick_line(rng):
    doc, page, r, _ = page_with_secret(rng)
    y = (r.y0 + r.y1) / 2
    page.draw_line((r.x0, y), (r.x1, y), color=BLACK, width=r.height + 2)
    return doc


def picture_on_text(rng):
    doc, page, r, _ = page_with_secret(rng)
    pix = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 60, 12))
    pix.set_rect(pix.irect, (20, 20, 20))
    page.insert_image(grow(r, rng), pixmap=pix, keep_proportion=False)
    return doc


def marked_not_applied(rng):
    doc, page, r, _ = page_with_secret(rng)
    page.add_redact_annot(r, fill=BLACK)
    return doc


def box_on_scan(rng):
    _, page, r, _ = page_with_secret(rng)
    doc, scan = scanned(rng, page)
    scan.draw_rect(grow(r, rng), fill=BLACK, color=None)
    return doc


def box_on_scan_with_ocr(rng):
    _, page, r, (lines, font, size) = page_with_secret(rng)
    doc, scan = scanned(rng, page)
    for i, line in enumerate(lines):
        scan.insert_text((60, 100 + i * size * 1.6), line, fontsize=size, fontname=font, render_mode=3)
    scan.draw_rect(grow(r, rng), fill=BLACK, color=None)
    return doc


def pen_on_rotated_scan(rng):
    _, page, r, _ = page_with_secret(rng)
    doc, scan = scanned(rng, page)
    ink(scan, r, r.height + 3, BLACK)
    scan.set_rotation(rng.choice([90, 180, 270]))
    return doc


# --- hidden well, or nothing to hide ---
def removed(rng):
    doc, page, r, _ = page_with_secret(rng)
    page.add_redact_annot(r, fill=BLACK)
    page.apply_redactions()
    return doc


def burned_scan(rng):
    _, page, r, _ = page_with_secret(rng)
    page.draw_rect(grow(r, rng), fill=BLACK, color=None)
    return scanned(rng, page)[0]


def burned_scan_box_again(rng):
    # The picture is already black there, and somebody drew the box once more.
    _, page, r, _ = page_with_secret(rng)
    page.draw_rect(r, fill=BLACK, color=None)
    doc, scan = scanned(rng, page)
    scan.draw_rect(r + (-1, -1, 1, 1), fill=BLACK, color=None)
    return doc


def plain(rng):
    return page_with_secret(rng)[0]


def marker(rng):
    doc, page, r, _ = page_with_secret(rng)
    annot = page.add_highlight_annot(r)
    annot.set_colors(stroke=rng.choice([(1, 1, 0), (0, 1, 0), (1, 0.4, 0.4), (0.4, 0.7, 1)]))
    annot.update()
    return doc


def underline(rng):
    doc, page, r, _ = page_with_secret(rng)
    page.draw_line((r.x0, r.y1 - 1), (r.x1, r.y1 - 1), color=BLACK, width=rng.choice([0.5, 1, 1.5]))
    return doc


def white_on_dark(rng):
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.draw_rect((50, 80, 545, 130), fill=(rng.uniform(0, 0.25),) * 3, color=None)
    page.insert_text((60, 110), f"Report for {rng.choice(LAST)}", fontsize=rng.choice([12, 16, 22]), color=(1, 1, 1))
    return doc


def table(rng):
    doc, page, _, _ = page_with_secret(rng)
    for i in range(6):
        page.draw_rect((60, 500 + i * 20, 400, 520 + i * 20), color=BLACK, fill=(0.2, 0.2, 0.3) if i == 0 else None)
        page.insert_text((64, 514 + i * 20), f"Row {i} {rng.choice(LAST)}", fontsize=10, color=(1, 1, 1) if i == 0 else BLACK)
    return doc


def scan(rng):
    return scanned(rng, page_with_secret(rng)[1])[0]


def figure(rng):
    doc, page, _, _ = page_with_secret(rng)
    for _ in range(5):
        x, y = rng.uniform(60, 400), rng.uniform(480, 700)
        page.draw_rect((x, y, x + rng.uniform(20, 120), y + rng.uniform(10, 80)), fill=(rng.random(), rng.random(), rng.random()), color=None)
    return doc


LEAK = [box, black_highlight, rect_annotation, pen_annotation, thick_line, picture_on_text, marked_not_applied, box_on_scan, box_on_scan_with_ocr, pen_on_rotated_scan]
CLEAN = [removed, burned_scan, burned_scan_box_again, plain, marker, underline, white_on_dark, table, scan, figure]


def main():
    out, n = Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 50
    out.mkdir(parents=True, exist_ok=True)
    for label, kinds in (("leak", LEAK), ("clean", CLEAN)):
        for kind in kinds:
            rng = random.Random(f"redaction-ci/{kind.__name__}")
            for i in range(n):
                doc = kind(rng)
                doc.save(out / f"{label}__{kind.__name__}__{i:03}.pdf", deflate=True)
                doc.close()


if __name__ == "__main__":
    main()
