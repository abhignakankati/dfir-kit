import os
import zlib

PAGE_W = 595.28
PAGE_H = 841.89
MARGIN_X = 40.0
TOP_Y = PAGE_H - 40.0
BOTTOM_Y = 48.0
CONTENT_W = PAGE_W - (2 * MARGIN_X)

NAVY = (0.059, 0.161, 0.259)
INK = (0.118, 0.161, 0.231)
MUTED = (0.392, 0.455, 0.545)
BORDER = (0.850, 0.880, 0.920)
ROW_ALT = (0.973, 0.980, 0.988)
CARD_BG = (0.965, 0.975, 0.988)
NOTICE_BG = (1.000, 0.984, 0.922)
NOTICE_BORDER = (0.960, 0.820, 0.400)
NOTICE_INK = (0.471, 0.208, 0.059)
WHITE = (1.0, 1.0, 1.0)

SEV_COLORS = {
    "critical": (0.600, 0.106, 0.106),
    "high": (0.863, 0.149, 0.149),
    "medium": (0.851, 0.467, 0.024),
    "low": (0.145, 0.388, 0.922),
    "informational": (0.278, 0.333, 0.412),
    "clean": (0.086, 0.639, 0.290),
    "none": (0.086, 0.639, 0.290),
}

_NARROW_CHARS = set("ilIjtf1!|.,;:'` ")
_WIDE_CHARS = set("mwMWGOQ@#%&")


def _pdf_bytes(text):
    # Encode text into WinAnsi (cp1252) and escape PDF literal string delimiters.
    raw = str(text or "").replace("\r", " ").replace("\n", " ")
    encoded = raw.encode("cp1252", errors="replace")
    out = bytearray()
    for b in encoded:
        if b in (40, 41, 92):  # '(', ')', '\'
            out.append(92)
        out.append(b)
    return bytes(out)


def _char_width(ch, font_size, mono=False):
    # Estimate glyph width in points for Helvetica or fixed-pitch Courier.
    if mono:
        return font_size * 0.60
    if ch in _NARROW_CHARS:
        return font_size * 0.28
    if ch in _WIDE_CHARS:
        return font_size * 0.78
    if ch.isupper() or ch.isdigit():
        return font_size * 0.62
    return font_size * 0.50


def _text_width(text, font_size, mono=False):
    # Estimate total width in points of a single-line string.
    return sum(_char_width(ch, font_size, mono=mono) for ch in str(text or ""))


def _wrap_text(text, max_width, font_size, mono=False):
    # Word-wrap text to fit max_width, breaking long tokens (paths/hashes) cleanly.
    cleaned = " ".join(str(text or "").split())
    if not cleaned:
        return ["-"]
    lines = []
    cur = ""
    cur_w = 0.0
    space_w = _char_width(" ", font_size, mono=mono)

    for word in cleaned.split(" "):
        word_w = _text_width(word, font_size, mono=mono)
        if not cur:
            if word_w <= max_width:
                cur, cur_w = word, word_w
            else:
                lines.extend(_split_long_token(word, max_width, font_size, mono=mono))
                cur = lines.pop() if lines else ""
                cur_w = _text_width(cur, font_size, mono=mono)
        elif cur_w + space_w + word_w <= max_width:
            cur = f"{cur} {word}"
            cur_w += space_w + word_w
        else:
            lines.append(cur)
            if word_w <= max_width:
                cur, cur_w = word, word_w
            else:
                split_parts = _split_long_token(word, max_width, font_size, mono=mono)
                lines.extend(split_parts[:-1])
                cur = split_parts[-1]
                cur_w = _text_width(cur, font_size, mono=mono)
    if cur:
        lines.append(cur)
    return lines or ["-"]


def _split_long_token(token, max_width, font_size, mono=False):
    # Split a long unbroken string (such as a path or SHA-256 hex) across lines.
    parts = []
    buf = ""
    buf_w = 0.0
    for ch in token:
        cw = _char_width(ch, font_size, mono=mono)
        if buf and buf_w + cw > max_width:
            parts.append(buf)
            buf = ch
            buf_w = cw
        else:
            buf += ch
            buf_w += cw
    if buf:
        parts.append(buf)
    return parts or [""]


class _PdfCanvas:
    # Minimal multi-page PDF 1.4 canvas using standard Type1 Helvetica and Courier fonts.

    def __init__(self, case_id):
        self.case_id = str(case_id)
        self.pages = []
        self.cur = bytearray()
        self.y = TOP_Y
        self._new_page(first=True)

    def _new_page(self, first=False):
        if not first:
            self.pages.append(self.cur)
        self.cur = bytearray()
        self.y = TOP_Y

    def ensure_space(self, height):
        # Start a new page if less than height points remain above the footer margin.
        if self.y - height < BOTTOM_Y:
            self._new_page()
            return True
        return False

    def rect(self, x, y, w, h, fill=None, stroke=None, line_width=0.6):
        # Draw a filled and/or stroked rectangle with PDF bottom-left coordinates.
        ops = []
        if fill is not None:
            ops.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke is not None:
            ops.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG {line_width:.2f} w")
        ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill is not None and stroke is not None:
            ops.append("B")
        elif fill is not None:
            ops.append("f")
        else:
            ops.append("S")
        self.cur.extend((" ".join(ops) + "\n").encode("ascii"))

    def line(self, x1, y1, x2, y2, color=BORDER, width=0.7):
        # Draw a straight line segment.
        cmd = f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S\n"
        self.cur.extend(cmd.encode("ascii"))

    def text(self, x, y, txt, font="F1", size=9.0, color=INK):
        # Draw single-line text at (x, y) baseline using F1 (Helvetica), F2 (Bold), or F3 (Courier).
        self.cur.extend(
            f"BT /{font} {size:.2f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg 1 0 0 1 {x:.2f} {y:.2f} Tm (".encode("ascii")
        )
        self.cur.extend(_pdf_bytes(txt))
        self.cur.extend(b") Tj ET\n")

    def section_heading(self, title):
        # Draw a section title with an underline divider.
        self.ensure_space(34)
        self.y -= 6
        self.text(MARGIN_X, self.y, title, font="F2", size=12.0, color=NAVY)
        self.y -= 5
        self.line(MARGIN_X, self.y, PAGE_W - MARGIN_X, self.y, color=BORDER, width=0.9)
        self.y -= 10

    def draw_badge(self, x, y, label, bg_color, font_size=7.5):
        # Draw a rounded-look colored severity badge and return its width.
        pad_x = 6.0
        w = max(44.0, _text_width(label.upper(), font_size) + pad_x * 2)
        h = font_size + 6.0
        self.rect(x, y - 3.0, w, h, fill=bg_color)
        self.text(x + pad_x, y + 0.5, label.upper(), font="F2", size=font_size, color=WHITE)
        return w

    def draw_table(self, columns, rows):
        # Render a multi-page table with wrapped cells, alternating row fills, and repeated headers.
        font_size = 8.0
        line_h = 10.5
        pad_x = 5.0
        pad_y = 5.0
        header_h = 19.0

        def _draw_header():
            self.ensure_space(header_h + line_h + pad_y * 2)
            self.rect(MARGIN_X, self.y - header_h, CONTENT_W, header_h, fill=ROW_ALT, stroke=BORDER)
            cx = MARGIN_X
            for col in columns:
                self.text(cx + pad_x, self.y - 13.0, col["title"].upper(), font="F2", size=7.5, color=MUTED)
                cx += col["width"]
            self.y -= header_h

        _draw_header()
        for idx, row in enumerate(rows):
            wrapped_cells = []
            max_lines = 1
            for col, cell in zip(columns, row):
                mono = col.get("mono", False)
                val = cell["text"] if isinstance(cell, dict) else cell
                lines = _wrap_text(val, col["width"] - pad_x * 2, font_size, mono=mono)
                wrapped_cells.append(lines)
                if len(lines) > max_lines:
                    max_lines = len(lines)
            row_h = max_lines * line_h + pad_y * 2

            if self.y - row_h < BOTTOM_Y:
                self._new_page()
                _draw_header()

            bg = ROW_ALT if idx % 2 == 1 else WHITE
            self.rect(MARGIN_X, self.y - row_h, CONTENT_W, row_h, fill=bg, stroke=BORDER, line_width=0.4)

            cx = MARGIN_X
            for col, cell, lines in zip(columns, row, wrapped_cells):
                if isinstance(cell, dict) and cell.get("badge"):
                    sev_col = SEV_COLORS.get(str(cell["text"]).lower(), MUTED)
                    self.draw_badge(cx + pad_x, self.y - pad_y - 8.5, cell["text"], sev_col, font_size=7.0)
                else:
                    font = "F3" if col.get("mono") else ("F2" if col.get("bold") else "F1")
                    ty = self.y - pad_y - 8.0
                    for ln in lines:
                        self.text(cx + pad_x, ty, ln, font=font, size=font_size, color=INK)
                        ty -= line_h
                cx += col["width"]
            self.y -= row_h
        self.y -= 8

    def finalize_bytes(self):
        # Stamp page footers onto all pages and serialize as a compressed PDF 1.4 document.
        self.pages.append(self.cur)
        total = len(self.pages)
        stamped_pages = []
        for idx, stream in enumerate(self.pages, start=1):
            buf = bytearray(stream)
            footer_line = f"{BORDER[0]:.3f} {BORDER[1]:.3f} {BORDER[2]:.3f} RG 0.50 w {MARGIN_X:.2f} 34.00 m {PAGE_W - MARGIN_X:.2f} 34.00 l S\n"
            buf.extend(footer_line.encode("ascii"))
            left_txt = f"Portable DFIR Kit - Automated Triage Report | Case {self.case_id}"
            right_txt = f"Page {idx} of {total}"
            buf.extend(f"BT /F1 8.00 Tf {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg 1 0 0 1 {MARGIN_X:.2f} 22.00 Tm (".encode("ascii"))
            buf.extend(_pdf_bytes(left_txt))
            buf.extend(b") Tj ET\n")
            rx = PAGE_W - MARGIN_X - _text_width(right_txt, 8.0)
            buf.extend(f"BT /F1 8.00 Tf {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg 1 0 0 1 {rx:.2f} 22.00 Tm (".encode("ascii"))
            buf.extend(_pdf_bytes(right_txt))
            buf.extend(b") Tj ET\n")
            stamped_pages.append(bytes(buf))

        return _assemble_pdf(stamped_pages)


def _assemble_pdf(page_streams):
    # Serialize Catalog, Pages, Font dictionaries, and compressed Page objects with an xref table.
    objects = []
    # Object 1: Catalog, Object 2: Pages, Objects 3..5: Fonts
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_obj_ids = [6 + (i * 2) for i in range(len(page_streams))]
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_streams)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n")
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n")

    for i, raw_stream in enumerate(page_streams):
        page_id = 6 + (i * 2)
        content_id = page_id + 1
        compressed = zlib.compress(raw_stream)
        page_obj = (
            f"{page_id} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
            f"/Contents {content_id} 0 R >>\n"
            f"endobj\n"
        ).encode("ascii")
        content_obj = (
            f"{content_id} 0 obj\n"
            f"<< /Length {len(compressed)} /Filter /FlateDecode >>\n"
            f"stream\n".encode("ascii")
            + compressed
            + b"\nendstream\nendobj\n"
        )
        objects.append(page_obj)
        objects.append(content_obj)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def build_pdf_report(
    case_dir,
    case_info,
    findings=None,
    timeline=None,
    manifest_lines=None,
    custody=None,
    severity_counts=None,
    actions=None,
    evtx_channels=None,
    correlated=None,
):
    # Render a multi-page PDF incident triage report to <case_dir>/report/report.pdf.
    info = dict(case_info or {})
    findings = list(findings or [])
    timeline = list(timeline or [])
    manifest_lines = list(manifest_lines or [])
    custody = list(custody or [])
    actions = list(actions or [])
    evtx_channels = list(evtx_channels or [])
    correlated = dict(correlated or {})
    overall = str(info.get("overall_severity") or "Clean")

    pdf = _PdfCanvas(info.get("case_id", "CASE"))

    # Top header banner
    banner_h = 54.0
    pdf.rect(MARGIN_X, pdf.y - banner_h, CONTENT_W, banner_h, fill=NAVY)
    pdf.text(MARGIN_X + 14, pdf.y - 23, "Portable DFIR Kit - Incident Triage Report", font="F2", size=14.0, color=WHITE)
    pdf.text(
        MARGIN_X + 14,
        pdf.y - 40,
        f"Case {info.get('case_id', '-')}  |  Generated {info.get('generated_at', '-')}",
        font="F1",
        size=9.0,
        color=(0.80, 0.85, 0.90),
    )
    badge_label = f"Overall Severity: {overall}".upper()
    badge_txt_w = _text_width(badge_label, 8.0)
    badge_w = max(136.0, badge_txt_w + 20.0)
    badge_x = PAGE_W - MARGIN_X - badge_w - 12
    sev_bg = SEV_COLORS.get(overall.lower(), SEV_COLORS["clean"])
    pdf.rect(badge_x, pdf.y - 36, badge_w, 20.0, fill=sev_bg)
    pdf.text(badge_x + (badge_w - badge_txt_w) / 2.0, pdf.y - 29, badge_label, font="F2", size=8.0, color=WHITE)
    pdf.y -= banner_h + 12

    # Mode B notice if present
    if info.get("mode_note"):
        note_lines = _wrap_text(f"Collection mode: {info['mode_note']}", CONTENT_W - 20, 8.5)
        box_h = len(note_lines) * 11.5 + 12
        pdf.ensure_space(box_h + 6)
        pdf.rect(MARGIN_X, pdf.y - box_h, CONTENT_W, box_h, fill=NOTICE_BG, stroke=NOTICE_BORDER)
        ty = pdf.y - 14
        for ln in note_lines:
            pdf.text(MARGIN_X + 10, ty, ln, font="F1", size=8.5, color=NOTICE_INK)
            ty -= 11.5
        pdf.y -= box_h + 10

    # 1. Case Summary
    pdf.section_heading("1. Case Summary")
    summary_rows = [
        ["Case ID", str(info.get("case_id", "-")), "Machine Name", str(info.get("hostname", "-"))],
        ["Date & Time (UTC)", str(info.get("generated_at", "-")), "OS / Windows", str(info.get("os_version", "-"))],
        ["Tool Version", str(info.get("tool_version", "-")), "Overall Severity", overall],
    ]
    kv_w = CONTENT_W / 4.0
    for r_idx, row in enumerate(summary_rows):
        row_lines = [_wrap_text(val, kv_w - 10, 8.0) for val in row]
        rh = max(len(ls) for ls in row_lines) * 10.5 + 10
        pdf.ensure_space(rh)
        for c_idx in range(4):
            cx = MARGIN_X + c_idx * kv_w
            is_label = c_idx % 2 == 0
            pdf.rect(cx, pdf.y - rh, kv_w, rh, fill=CARD_BG if is_label else WHITE, stroke=BORDER, line_width=0.4)
            ty = pdf.y - 13
            for ln in row_lines[c_idx]:
                pdf.text(cx + 5, ty, ln, font="F2" if is_label else "F1", size=8.0, color=MUTED if is_label else INK)
                ty -= 10.5
        pdf.y -= rh
    pdf.y -= 8

    if severity_counts:
        pdf.ensure_space(24)
        px = MARGIN_X
        for level in ("Critical", "High", "Medium", "Low"):
            cnt = severity_counts.get(level, 0)
            bw = pdf.draw_badge(px, pdf.y - 10, f"{level}: {cnt}", SEV_COLORS[level.lower()], font_size=7.5)
            px += bw + 8
        pdf.y -= 24

    # 2. Findings
    pdf.section_heading(f"2. Findings ({len(findings)})")
    if findings:
        f_cols = [
            {"title": "Severity", "width": 58.0},
            {"title": "ID / Title", "width": 122.0, "bold": True},
            {"title": "Description", "width": 125.0},
            {"title": "File or Key", "width": 105.0, "mono": True},
            {"title": "Time", "width": 105.28, "mono": True},
        ]
        f_rows = [
            [
                {"text": str(f.get("severity", "Low")), "badge": True},
                f"[{f.get('id', '-')}] ({f.get('source', '-')}) {f.get('title', '-')}",
                str(f.get("description", "") or "-"),
                str(f.get("artifact_path", "") or "-"),
                str(f.get("timestamp", "") or "-"),
            ]
            for f in findings
        ]
        pdf.draw_table(f_cols, f_rows)
    else:
        pdf.ensure_space(18)
        pdf.text(MARGIN_X, pdf.y - 10, "No suspicious findings recorded.", font="F1", size=9.0, color=MUTED)
        pdf.y -= 20

    # 3. Timeline of Events
    pdf.section_heading(f"3. Timeline of Events ({len(timeline)})")
    if timeline:
        t_cols = [
            {"title": "Timestamp", "width": 106.0, "mono": True},
            {"title": "Severity", "width": 58.0},
            {"title": "Source", "width": 50.0},
            {"title": "Event", "width": 166.0},
            {"title": "Artifact", "width": 135.28, "mono": True},
        ]
        t_rows = [
            [
                str(ev.get("timestamp", "") or "No timestamp"),
                {"text": str(ev.get("severity", "Low")), "badge": True},
                str(ev.get("source", "-")),
                str(ev.get("title", "-")),
                str(ev.get("artifact_path", "") or "-"),
            ]
            for ev in timeline
        ]
        pdf.draw_table(t_cols, t_rows)
    else:
        pdf.ensure_space(18)
        pdf.text(MARGIN_X, pdf.y - 10, "No timeline events available.", font="F1", size=9.0, color=MUTED)
        pdf.y -= 20

    # 4. Recommended Actions
    pdf.section_heading("4. Recommended Actions")
    act_list = actions or [
        "Disconnect the suspected machine from the network without wiping or formatting the disk.",
        "Reset passwords for affected user and administrator accounts from a known-clean device.",
        "Verify evidence integrity using manifest.sha256 before sharing the Case folder.",
    ]
    for idx, act in enumerate(act_list, start=1):
        lines = _wrap_text(f"{idx}. {act}", CONTENT_W - 12, 8.5)
        h = len(lines) * 11.5 + 3
        pdf.ensure_space(h)
        ty = pdf.y - 9
        for ln in lines:
            pdf.text(MARGIN_X + 6, ty, ln, font="F1", size=8.5, color=INK)
            ty -= 11.5
        pdf.y -= h
    pdf.y -= 6

    # 5. Evidence List & SHA-256 Hashes
    pdf.section_heading(f"5. Evidence List & SHA-256 Hashes ({len(manifest_lines)})")
    if manifest_lines:
        m_cols = [
            {"title": "Evidence File", "width": 195.28, "mono": True},
            {"title": "SHA-256 Digest", "width": 320.0, "mono": True},
        ]
        m_rows = []
        for item in manifest_lines:
            if isinstance(item, dict):
                m_rows.append([str(item.get("path", "-")), str(item.get("sha256", "-"))])
            else:
                parts = str(item).split(" ", 1)
                m_rows.append([parts[1] if len(parts) > 1 else str(item), parts[0] if len(parts) > 1 else ""])
        pdf.draw_table(m_cols, m_rows)
    else:
        pdf.ensure_space(18)
        pdf.text(MARGIN_X, pdf.y - 10, "No manifest entries found.", font="F1", size=9.0, color=MUTED)
        pdf.y -= 20

    # 6. Chain of Custody Log
    pdf.section_heading(f"6. Chain of Custody Log ({len(custody)})")
    if custody:
        c_cols = [
            {"title": "Time (UTC)", "width": 108.0, "mono": True},
            {"title": "Step", "width": 95.0, "mono": True},
            {"title": "Tool", "width": 68.0},
            {"title": "Status", "width": 52.0, "bold": True},
            {"title": "Detail", "width": 192.28, "mono": True},
        ]
        c_rows = [
            [
                str(c.get("time", "-")),
                str(c.get("step", "-")),
                str(c.get("tool", "-")),
                str(c.get("status", "-")),
                str(c.get("detail", "") or "-"),
            ]
            for c in custody
        ]
        pdf.draw_table(c_cols, c_rows)
    else:
        pdf.ensure_space(18)
        pdf.text(MARGIN_X, pdf.y - 10, "No custody entries recorded.", font="F1", size=9.0, color=MUTED)
        pdf.y -= 20

    # 7. Limitations & Scope
    pdf.section_heading("7. Limitations & Scope")
    lim_text = (
        "This report is generated by an automated preliminary triage tool and is not a replacement "
        "for a full forensic examination or court-certified acquisition. Live collection (Mode A) "
        "requires Administrator privileges and touches volatile memory while running; offline boot "
        "collection (Mode B) cannot capture RAM and requires recovery keys for BitLocker-encrypted "
        "drives. Use only on systems you own or are authorized to examine."
    )
    lim_lines = _wrap_text(lim_text, CONTENT_W - 20, 8.2)
    lim_h = len(lim_lines) * 11.0 + 14
    pdf.ensure_space(lim_h)
    pdf.rect(MARGIN_X, pdf.y - lim_h, CONTENT_W, lim_h, fill=NOTICE_BG, stroke=NOTICE_BORDER)
    ty = pdf.y - 13
    for ln in lim_lines:
        pdf.text(MARGIN_X + 10, ty, ln, font="F1", size=8.2, color=NOTICE_INK)
        ty -= 11.0
    pdf.y -= lim_h + 6

    # 8. Correlated Activity & MITRE ATT&CK Summary
    groups = correlated.get("groups") or []
    attack_summary = correlated.get("attack_summary") or []
    if groups or attack_summary:
        pdf.section_heading("8. Correlated Activity & MITRE ATT&CK Mapping")
        if groups:
            g_cols = [
                {"title": "Status", "width": 100.0, "bold": True},
                {"title": "Severity", "width": 60.0},
                {"title": "Entity", "width": 165.28, "mono": True},
                {"title": "Sources", "width": 95.0},
                {"title": "Findings", "width": 95.0, "mono": True},
            ]
            g_rows = [
                [
                    str(g.get("status", "-")),
                    {"text": str(g.get("severity", "Low")), "badge": True},
                    str(g.get("correlation_key", "-")),
                    ", ".join(g.get("sources") or []),
                    ", ".join(g.get("finding_ids") or []),
                ]
                for g in groups[:30]
            ]
            pdf.draw_table(g_cols, g_rows)
        if attack_summary:
            a_cols = [
                {"title": "Technique", "width": 225.28, "mono": True},
                {"title": "Tactic", "width": 130.0},
                {"title": "Basis", "width": 80.0},
                {"title": "Count", "width": 80.0},
            ]
            a_rows = [
                [
                    f"{a.get('technique_id', '-')} - {a.get('name', '-')}",
                    str(a.get("tactic", "-")),
                    str(a.get("mapping_basis", "-")),
                    str(len(a.get("finding_ids") or [])),
                ]
                for a in attack_summary
            ]
            pdf.draw_table(a_cols, a_rows)

    # 9. EVTX Log Channels Scanned
    if evtx_channels:
        pdf.section_heading(f"9. EVTX Log Channels Scanned ({len(evtx_channels)})")
        ch_cols = [
            {"title": "Channel / File", "width": 245.28, "mono": True},
            {"title": "Status", "width": 60.0},
            {"title": "Records", "width": 65.0},
            {"title": "Catalog Hits", "width": 70.0},
            {"title": "Crit/Err/Warn", "width": 75.0, "mono": True},
        ]
        ch_rows = []
        for ch in evtx_channels:
            lc = ch.get("level_counts") or {}
            ch_rows.append([
                str(ch.get("channel") or ch.get("file") or "-"),
                str(ch.get("status") or "ok"),
                str(ch.get("total_records") or 0),
                str(ch.get("catalog_hits") or 0),
                f"{lc.get('Critical', 0)}/{lc.get('Error', 0)}/{lc.get('Warning', 0)}",
            ])
        pdf.draw_table(ch_cols, ch_rows)

    out_dir = os.path.join(case_dir, "report")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "report.pdf")
    with open(out_path, "wb") as f:
        f.write(pdf.finalize_bytes())
    return out_path
