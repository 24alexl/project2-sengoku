"""
generate_samples.py  (Jackie)

Creates the four sample files used by the demos, with the standard library only.
Output is DETERMINISTIC (fixed contents, fixed zip timestamps), so everyone who
runs it gets byte-identical files and therefore identical SHA-256 hashes.

Run from the project root:   python3 sample_docs/generate_samples.py
"""

import os
import struct
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))


def out(name):
    return os.path.join(HERE, name)


# ---------- bounty_notice.txt ----------
def make_txt():
    text = (
        "WORLD GOVERNMENT - MARINE HEADQUARTERS\n"
        "OFFICIAL BOUNTY NOTICE\n"
        "\n"
        "Subject: Nico Robin\n"
        "Alias:   Devil Child\n"
        "Bounty:  79,000,000 berries (Dead or Alive)\n"
        "Status:  ACTIVE\n"
        "\n"
        "Issued by order of Fleet Admiral Sengoku.\n"
    )
    with open(out("bounty_notice.txt"), "w", newline="\n", encoding="utf-8") as f:
        f.write(text)


# ---------- buster_call.pdf (hand-built single-page PDF) ----------
def make_pdf():
    lines = [
        "BUSTER CALL AUTHORIZATION",
        "Target: Enies Lobby",
        "Requested by: CP9 Directorate",
        "Fleet: 10 warships, Vice Admiral Tsuru commanding",
        "Awaiting approval of the Fleet Admiral.",
    ]
    content = ["BT", "/F1 20 Tf", "72 720 Td", "24 TL"]
    for line in lines:
        content.append(f"({line}) Tj T*")
    content.append("ET")
    stream = "\n".join(content).encode("latin-1")

    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(pdf))
        pdf += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(pdf)
    pdf += f"xref\n0 {len(objs) + 1}\n".encode()
    pdf += b"0000000000 65535 f \n"
    for off in offsets:
        pdf += f"{off:010d} 00000 n \n".encode()
    pdf += (f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    with open(out("buster_call.pdf"), "wb") as f:
        f.write(bytes(pdf))


# ---------- marine_emblem.png (64x64 RGB, drawn pixel by pixel) ----------
def make_png():
    size = 64
    rows = []
    for y in range(size):
        row = bytearray([0])                    # filter type 0 (none)
        for x in range(size):
            dx, dy = x - 32, y - 32
            d2 = dx * dx + dy * dy
            if d2 < 14 ** 2:                    # white disc
                px = (255, 255, 255)
            elif d2 < 28 ** 2:                  # navy ring
                px = (0, 40, 120)
            else:                               # dark blue background
                px = (10, 20, 60)
            if abs(dx) < 3 and 14 <= abs(dy) < 28:   # cross bars on the ring
                px = (255, 255, 255)
            if abs(dy) < 3 and 14 <= abs(dx) < 28:
                px = (255, 255, 255)
            row += bytes(px)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        body = tag + data
        return (struct.pack(">I", len(data)) + body
                + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    with open(out("marine_emblem.png"), "wb") as f:
        f.write(png)


# ---------- supply_requisition.docx (minimal valid Word file) ----------
def make_docx():
    ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    paras = [
        "MARINE HQ SUPPLY REQUISITION",
        "Item: 500 cannonballs, 120 barrels of gunpowder",
        "Destination: G-5 Base",
        "Requested by: Vice Admiral Tsuru",
        "Approval required from Fleet Admiral Sengoku.",
    ]
    body = "".join(f"<w:p><w:r><w:t>{t}</w:t></w:r></w:p>" for t in paras)
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<w:document {ns}><w:body>{body}</w:body></w:document>')
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>')
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>')

    with zipfile.ZipFile(out("supply_requisition.docx"), "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", content_types),
                           ("_rels/.rels", rels),
                           ("word/document.xml", document)):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))  # fixed => deterministic
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


if __name__ == "__main__":
    make_txt()
    make_pdf()
    make_png()
    make_docx()
    print("Sample files written to", HERE)