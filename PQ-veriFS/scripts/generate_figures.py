#!/usr/bin/env python3
"""
Generate publication-grade vector PDF figures for Paper-veriFS directly from
measured Raspberry Pi 5 JSON benchmark outputs using PyCairo.
"""
import json
import math
import os
import cairo

RES_DIR = "/home/bigdatalab/skim/PQ-veriFS/results"
FIG_DIR = "/home/bigdatalab/skim/Paper-veriFS/figure"
os.makedirs(FIG_DIR, exist_ok=True)

# Colorblind-safe academic palette (Okabe-Ito / IEEE/ACM inspired)
C_NAVY   = (0.11, 0.25, 0.45)
C_BLUE   = (0.16, 0.47, 0.74)
C_TEAL   = (0.11, 0.62, 0.56)
C_ORANGE = (0.89, 0.47, 0.13)
C_RED    = (0.80, 0.22, 0.20)
C_PURPLE = (0.48, 0.31, 0.63)
C_GOLD   = (0.85, 0.65, 0.13)
C_GRAY   = (0.45, 0.48, 0.52)
C_LGRAY  = (0.88, 0.90, 0.92)
C_BG     = (0.985, 0.99, 0.995)
C_DARK   = (0.13, 0.15, 0.18)


def load_json(name):
    with open(os.path.join(RES_DIR, name), "r") as f:
        return json.load(f)


def set_font(ctx, size=9.0, bold=False, family="DejaVu Sans"):
    weight = cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL
    ctx.select_font_face(family, cairo.FONT_SLANT_NORMAL, weight)
    ctx.set_font_size(size)


def draw_text(ctx, x, y, text, size=9.0, bold=False, color=C_DARK, align="left", valign="baseline", angle=0.0):
    ctx.save()
    set_font(ctx, size, bold)
    ctx.set_source_rgb(*color)
    ext = ctx.text_extents(text)
    ctx.translate(x, y)
    if angle != 0.0:
        ctx.rotate(angle)
    dx = 0.0
    if align == "center":
        dx = -(ext.width / 2.0 + ext.x_bearing)
    elif align == "right":
        dx = -(ext.width + ext.x_bearing)
    dy = 0.0
    if valign == "middle":
        dy = -(ext.height / 2.0 + ext.y_bearing)
    elif valign == "top":
        dy = -ext.y_bearing
    ctx.move_to(dx, dy)
    ctx.show_text(text)
    ctx.restore()


def round_rect(ctx, x, y, w, h, r=5.0):
    ctx.new_sub_path()
    ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    ctx.close_path()


def draw_box(ctx, x, y, w, h, title, subtitle="", fill=(0.95, 0.97, 1.0), stroke=C_BLUE,
             title_color=C_DARK, r=5.0, lw=1.2, title_size=8.5, sub_size=7.0):
    ctx.save()
    round_rect(ctx, x, y, w, h, r)
    ctx.set_source_rgb(*fill)
    ctx.fill_preserve()
    ctx.set_source_rgb(*stroke)
    ctx.set_line_width(lw)
    ctx.stroke()
    if subtitle:
        lines = subtitle.split("\n")
        draw_text(ctx, x + w / 2, y + 13, title, size=title_size, bold=True, color=title_color, align="center")
        for idx, line in enumerate(lines):
            draw_text(ctx, x + w / 2, y + 25 + idx * 9.5, line, size=sub_size, bold=False, color=C_DARK, align="center")
    else:
        draw_text(ctx, x + w / 2, y + h / 2, title, size=title_size, bold=True, color=title_color, align="center", valign="middle")
    ctx.restore()


def draw_arrow(ctx, x1, y1, x2, y2, color=C_DARK, lw=1.2, dashed=False, head=5.5):
    ctx.save()
    ctx.set_source_rgb(*color)
    ctx.set_line_width(lw)
    if dashed:
        ctx.set_dash([3.5, 2.5])
    ctx.move_to(x1, y1)
    ctx.line_to(x2, y2)
    ctx.stroke()
    ctx.set_dash([])
    ang = math.atan2(y2 - y1, x2 - x1)
    ctx.move_to(x2, y2)
    ctx.line_to(x2 - head * math.cos(ang - 0.42), y2 - head * math.sin(ang - 0.42))
    ctx.line_to(x2 - head * math.cos(ang + 0.42), y2 - head * math.sin(ang + 0.42))
    ctx.close_path()
    ctx.fill()
    ctx.restore()


def draw_axes(ctx, x0, y0, w, h, ymax, yticks, ylabel, title="", yfmt="{:.0f}"):
    ctx.save()
    # Background panel
    ctx.set_source_rgb(*C_BG)
    ctx.rectangle(x0, y0, w, h)
    ctx.fill()

    # Horizontal gridlines & ticks
    for tv in yticks:
        yy = y0 + h - (tv / ymax) * h
        ctx.set_source_rgb(*C_LGRAY)
        ctx.set_line_width(0.6)
        ctx.move_to(x0, yy)
        ctx.line_to(x0 + w, yy)
        ctx.stroke()
        draw_text(ctx, x0 - 5, yy, yfmt.format(tv), size=7.5, color=C_DARK, align="right", valign="middle")

    # Axes frame
    ctx.set_source_rgb(*C_DARK)
    ctx.set_line_width(0.9)
    ctx.move_to(x0, y0)
    ctx.line_to(x0, y0 + h)
    ctx.line_to(x0 + w, y0 + h)
    ctx.stroke()

    if ylabel:
        draw_text(ctx, x0 - 34, y0 + h / 2, ylabel, size=8.5, bold=True, color=C_DARK, align="center", valign="middle", angle=-math.pi / 2)
    if title:
        draw_text(ctx, x0 + w / 2, y0 - 9, title, size=9.2, bold=True, color=C_NAVY, align="center")
    ctx.restore()


def draw_legend(ctx, x, y, items, horiz=True, col_w=110, size=7.5):
    ctx.save()
    for i, (label, color, style) in enumerate(items):
        lx = x + (i * col_w if horiz else 0)
        ly = y + (0 if horiz else i * 13)
        if style == "box":
            ctx.set_source_rgb(*color)
            ctx.rectangle(lx, ly - 5, 9, 7)
            ctx.fill()
        elif style == "line":
            ctx.set_source_rgb(*color)
            ctx.set_line_width(1.8)
            ctx.move_to(lx, ly - 1.5)
            ctx.line_to(lx + 12, ly - 1.5)
            ctx.stroke()
            ctx.arc(lx + 6, ly - 1.5, 2.3, 0, 2 * math.pi)
            ctx.fill()
        draw_text(ctx, lx + (15 if style == "line" else 12), ly - 1, label, size=size, color=C_DARK, valign="middle")
    ctx.restore()


# =============================================================================
# FIG 1: Overall Architecture of PQ-VeriFS
# =============================================================================
def fig_overall_architecture():
    W, H = 560, 285
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "overall_architecture.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Title banner
    draw_text(ctx, W / 2, 15, "PQ-VeriFS: Post-Quantum File Integrity & Flash Storage Co-Design Architecture",
              size=10.0, bold=True, color=C_NAVY, align="center")

    # Layer bands
    bands = [
        (12, 24,  536, 46, (0.95, 0.97, 1.00), C_BLUE,   "User Space & Edge Applications"),
        (12, 78,  536, 102, (0.96, 0.99, 0.97), C_TEAL,   "Linux Kernel: VFS, Sleepable BPF LSM & Eviction-Resilient Cache (Linux 7.0+ ML-DSA)"),
        (12, 188, 536, 88, (0.99, 0.97, 0.94), C_ORANGE, "Flash Storage Layer (ext4 / F2FS on microSD / NVMe SSD)"),
    ]
    for bx, by, bw, bh, bf, bs, btitle in bands:
        round_rect(ctx, bx, by, bw, bh, 6)
        ctx.set_source_rgb(*bf)
        ctx.fill_preserve()
        ctx.set_source_rgb(*bs)
        ctx.set_line_width(1.0)
        ctx.set_dash([4, 2])
        ctx.stroke()
        ctx.set_dash([])
        draw_text(ctx, bx + 8, by + 11, btitle, size=7.8, bold=True, color=bs)

    # User-space boxes
    draw_box(ctx, 24, 38, 145, 26, "Edge Services / Containers", "open(), execve(), mmap()", fill=(1, 1, 1), stroke=C_BLUE, title_size=7.8, sub_size=6.5)
    draw_box(ctx, 195, 38, 165, 26, "Pack Manager & OTA Signer", "Co-access grouping, Merkle pack, FIPS 204/205", fill=(1, 1, 1), stroke=C_BLUE, title_size=7.8, sub_size=6.5)
    draw_box(ctx, 385, 38, 150, 26, "PQ-VeriFS Verifier Daemon", "Pack read-ahead, ML-DSA / SLH-DSA / Hybrid", fill=(1, 1, 1), stroke=C_BLUE, title_size=7.8, sub_size=6.5)

    # Kernel boxes
    draw_box(ctx, 24, 94, 150, 44, "Sleepable BPF LSM Hooks", "lsm.s/file_open (fast/slow path)\ninode_setattr / setxattr / rename / unlink", fill=(1, 1, 1), stroke=C_TEAL, title_size=7.8, sub_size=6.4)
    draw_box(ctx, 195, 94, 165, 44, "ERVC Fixed-Budget BPF Map", "32 B/entry (3.2 MB / 100K files)\neBWS working-set freq pinning\nDecoupled from VFS iint shrinker", fill=(0.91, 0.98, 0.95), stroke=C_TEAL, title_size=7.8, sub_size=6.3)
    draw_box(ctx, 385, 94, 150, 44, "Crypto & fs-verity Engine", "Cortex-A76 HW SHA-256 (1.46 GB/s)\nbpf_verify_pkcs7_signature (ML-DSA)\nVerified Pack Root Map", fill=(1, 1, 1), stroke=C_PURPLE, title_size=7.8, sub_size=6.3)

    # Invalidation bar
    draw_box(ctx, 24, 147, 511, 24, "Security Invariants: Immediate Write/Metadata Invalidation  |  No VFS iint Eviction Storm  |  Crash-Safe Atomic Rename",
             fill=(0.99, 0.94, 0.94), stroke=C_RED, title_color=C_RED, title_size=7.3)

    # Storage boxes
    draw_box(ctx, 24, 204, 162, 62, "256 B ext4/F2FS Inode", "Inline xattr: user/security.pqverifs\nEXACTLY 64 B binding tag:\n(pack_id, idx, EVM hash, SHA-256)\n-> 0 external 4 KB xattr blocks!", fill=(1, 1, 1), stroke=C_ORANGE, title_size=7.8, sub_size=6.4)
    draw_box(ctx, 202, 204, 168, 62, "Tier 1: Static Co-Access Packs", "4 KB flash-aligned (*.pqpk)\nB=16..64 entries + Merkle root\n1 amortized PQC/Hybrid signature\nSequential read-ahead + batch verify", fill=(1, 0.98, 0.92), stroke=C_ORANGE, title_size=7.8, sub_size=6.4)
    draw_box(ctx, 386, 204, 149, 62, "Tier 2: Dynamic Append Log", "Crash-safe micro-batch (*.pqdl)\n/etc configs, OTA hotpatches, logs\nfdatasync + atomic rename\nUp to 64x lower write amplification", fill=(1, 1, 1), stroke=C_ORANGE, title_size=7.8, sub_size=6.4)

    # Arrows (clean non-overlapping routing)
    draw_arrow(ctx, 96, 64, 96, 94, C_BLUE)
    draw_arrow(ctx, 174, 114, 195, 114, C_TEAL)
    draw_text(ctx, 184, 108, "Hit", size=6.4, bold=True, color=C_TEAL, align="center")
    draw_arrow(ctx, 360, 114, 385, 114, C_PURPLE)
    draw_text(ctx, 372, 108, "Miss", size=6.4, bold=True, color=C_PURPLE, align="center")
    draw_arrow(ctx, 460, 94, 460, 64, C_PURPLE, dashed=True)
    # Route Pack Manager -> Tier-1 Pack along the right corridor (x=373) without crossing ERVC text
    ctx.save()
    ctx.set_source_rgb(*C_ORANGE)
    ctx.set_line_width(1.1)
    ctx.set_dash([3.5, 2.5])
    ctx.move_to(277, 64)
    ctx.line_to(277, 74)
    ctx.line_to(373, 74)
    ctx.line_to(373, 196)
    ctx.line_to(286, 196)
    ctx.stroke()
    ctx.restore()
    draw_arrow(ctx, 286, 196, 286, 204, C_ORANGE)
    draw_arrow(ctx, 96, 171, 96, 204, C_ORANGE)
    draw_arrow(ctx, 460, 171, 460, 204, C_ORANGE)
    draw_arrow(ctx, 186, 235, 202, 235, C_ORANGE)

    surf.finish()


# =============================================================================
# FIG 2: Inline Tag vs External Xattr / ea_inode Storage Layout Comparison
# =============================================================================
def fig_xattr_layout():
    W, H = 560, 220
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "xattr_layout.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    draw_text(ctx, W / 2, 15, "Metadata Storage Layout Comparison on Raspberry Pi 5 ext4 (256 B Inode, 4 KB Block)",
              size=9.5, bold=True, color=C_NAVY, align="center")

    # (a) Legacy PQC-IMA
    round_rect(ctx, 12, 26, 536, 86, 5)
    ctx.set_source_rgb(0.995, 0.96, 0.96)
    ctx.fill_preserve()
    ctx.set_source_rgb(*C_RED)
    ctx.set_line_width(1.0)
    ctx.stroke()
    draw_text(ctx, 22, 39, "(a) Legacy Per-File PQC-IMA (e.g., ML-DSA-87 = 4,627 B / SLH-DSA-128s = 7,856 B)", size=8.4, bold=True, color=C_RED)

    draw_box(ctx, 24, 48, 118, 52, "File Inode (256 B)", "Core inode (160 B)\nInline xattr (~96 B)\n[OVERFLOWS!]", fill=(1, 1, 1), stroke=C_RED, title_size=7.6, sub_size=6.4)
    draw_arrow(ctx, 142, 74, 166, 74, C_RED)
    draw_box(ctx, 166, 48, 128, 52, "External xattr Block", "4,096 B random block\nMax value ~4,000 B\nML-DSA-87 -> ENOSPC!", fill=(1, 0.92, 0.92), stroke=C_RED, title_size=7.6, sub_size=6.4)
    draw_arrow(ctx, 294, 74, 318, 74, C_RED, dashed=True)
    draw_box(ctx, 318, 48, 218, 52, "ext4 ea_inode Fallback (Per File)", "+1 hidden inode (256 B) + 2x 4 KB blocks\n12 KB flash/file; 0% dedup (high entropy)\nRandom I/O + severe microSD WAF", fill=(1, 1, 1), stroke=C_RED, title_size=7.6, sub_size=6.4)

    # (b) PQ-VeriFS
    round_rect(ctx, 12, 122, 536, 88, 5)
    ctx.set_source_rgb(0.95, 0.99, 0.97)
    ctx.fill_preserve()
    ctx.set_source_rgb(*C_TEAL)
    ctx.set_line_width(1.0)
    ctx.stroke()
    draw_text(ctx, 22, 135, "(b) Proposed PQ-VeriFS: 64-Byte Inline Binding Tag + Sequential Flash-Aligned Pack (B = 64 files)", size=8.4, bold=True, color=C_TEAL)

    draw_box(ctx, 24, 144, 155, 56, "File Inode (256 B) — 100% Inline", "Core inode (160 B)\nuser/security.pqverifs (64 B):\n[magic|algo|pack_id|idx|EVM|SHA256]\n0 external blocks! 0 ENOSPC!", fill=(1, 1, 1), stroke=C_TEAL, title_size=7.5, sub_size=6.3)
    draw_arrow(ctx, 179, 172, 208, 172, C_TEAL)
    draw_text(ctx, 193, 165, "pack_id", size=6.3, bold=True, color=C_TEAL, align="center")

    # Sequential pack diagram
    px, py, pw, ph = 208, 144, 328, 56
    round_rect(ctx, px, py, pw, ph, 4)
    ctx.set_source_rgb(1, 1, 1)
    ctx.fill_preserve()
    ctx.set_source_rgb(*C_BLUE)
    ctx.set_line_width(1.1)
    ctx.stroke()
    draw_text(ctx, px + pw / 2, py + 11, "Sequential 4 KB-Aligned Pack File (pack_NNNNNN.pqpk — 12 KB for 64 ML-DSA-87 files)",
              size=7.2, bold=True, color=C_NAVY, align="center")

    segs = [
        (px + 6,   54,  C_NAVY,   "Header\n64 B"),
        (px + 63,  122, C_BLUE,   "64 Leaf Entries (4,096 B)\n(ino, size, EVM, SHA-256)"),
        (px + 188, 92,  C_PURPLE, "1x PQC Sig\n4,627 B"),
        (px + 283, 39,  C_GRAY,   "4 KB\nPad"),
    ]
    for sx, sw, sc, slbl in segs:
        round_rect(ctx, sx, py + 18, sw, 32, 3)
        ctx.set_source_rgba(sc[0], sc[1], sc[2], 0.16)
        ctx.fill_preserve()
        ctx.set_source_rgb(*sc)
        ctx.set_line_width(0.9)
        ctx.stroke()
        ls = slbl.split("\n")
        for li, lt in enumerate(ls):
            draw_text(ctx, sx + sw / 2, py + 30 + li * 10, lt, size=6.4, bold=(li == 0), color=C_DARK, align="center")

    surf.finish()


# =============================================================================
# FIG 3: Exp 1 — Hardware Crypto Asymmetry on Raspberry Pi 5 (Cortex-A76)
# =============================================================================
def fig_exp1_crypto():
    d = load_json("exp1_crypto_asymmetry.json")
    W, H = 560, 215
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp1_crypto_asymmetry.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Panel (a): SHA-256 (HW) vs SHA3-256 (SW)
    x0, y0, pw, ph = 48, 30, 185, 138
    ymax = 1600.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 400, 800, 1200, 1600], "Throughput (MB/s)", "(a) RPi 5 Hash HW Asymmetry")
    ht = d["hash_throughput"]
    gw = pw / len(ht)
    bw = 21
    for i, row in enumerate(ht):
        cx = x0 + (i + 0.5) * gw
        for j, (val, col) in enumerate([(row["sha256_mbps"], C_TEAL), (row["sha3_256_mbps"], C_ORANGE)]):
            bh = (val / ymax) * ph
            bx = cx - bw - 2 + j * (bw + 4)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y0 + ph - bh, bw, bh)
            ctx.fill()
            draw_text(ctx, bx + bw / 2, y0 + ph - bh - 3, f"{val:.0f}", size=6.5, bold=True, color=col, align="center")
        draw_text(ctx, cx, y0 + ph + 11, row["size"], size=7.8, bold=True, align="center")
        draw_text(ctx, cx, y0 + ph + 21, f"({row['ratio']:.1f}x)", size=7.0, color=C_RED, align="center")
    draw_legend(ctx, x0 + 6, y0 + ph + 36, [("SHA-256 (HW sha2)", C_TEAL, "box"), ("SHA3-256 (SW)", C_ORANGE, "box")], col_w=96, size=7.2)

    # Panel (b): Signature Verify Latency (us) & Size annotation
    x1, y1, pw1, ph1 = 290, 30, 255, 138
    sigs = d["signatures"]
    ymax1 = 1800.0
    draw_axes(ctx, x1, y1, pw1, ph1, ymax1, [0, 450, 900, 1350, 1800], "Verify Latency (us)", "(b) Signature Verify Latency & Size")
    short_names = ["ECDSA", "RSA", "ML-44", "ML-65", "ML-87", "SLH-s", "SLH-f", "Hybrid"]
    cols = [C_GRAY, C_GRAY, C_BLUE, C_BLUE, C_NAVY, C_ORANGE, C_RED, C_PURPLE]
    gw1 = pw1 / len(sigs)
    bw1 = 19
    for i, row in enumerate(sigs):
        cx = x1 + (i + 0.5) * gw1
        v = row["verify_us"]
        bh = (v / ymax1) * ph1
        ctx.set_source_rgb(*cols[i])
        ctx.rectangle(cx - bw1 / 2, y1 + ph1 - bh, bw1, bh)
        ctx.fill()
        draw_text(ctx, cx, y1 + ph1 - bh - 3, f"{v:.0f}", size=6.3, bold=True, color=cols[i], align="center")
        draw_text(ctx, cx, y1 + ph1 + 10, short_names[i], size=6.9, bold=True, align="center")
        sz_str = f"{row['sig_bytes']/1024:.1f}K" if row["sig_bytes"] >= 1024 else f"{row['sig_bytes']}B"
        draw_text(ctx, cx, y1 + ph1 + 20, sz_str, size=6.2, color=C_GRAY, align="center")
    draw_text(ctx, x1 + pw1 / 2, y1 + ph1 + 35, "Bar labels: verify time (us)  |  Bottom row: signature size (B / KB)",
              size=6.8, color=C_DARK, align="center")

    surf.finish()


# =============================================================================
# FIG 4: Exp 2 — Storage Overhead Comparison (1,024 Edge Files on ext4)
# =============================================================================
def fig_exp2_storage():
    d = load_json("exp2_xattr_storage.json")
    W, H = 520, 225
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp2_storage_overhead.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    rows = d["corpus_storage"]
    x0, y0, pw, ph = 58, 30, 442, 145
    ymax = 14000.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 3500, 7000, 10500, 14000], "Extra Disk Metadata (KB)",
              "Metadata Storage Overhead Across 1,024 Edge Files on RPi 5 ext4")

    gw = pw / len(rows)
    bw = 24
    for i, r in enumerate(rows):
        cx = x0 + (i + 0.5) * gw
        vals = [
            (r["ima_ea_inode_extra_kb"], C_RED,    f"{r['ima_ea_inode_extra_kb']:.0f}"),
            (r["pqvf_b32_extra_kb"],     C_BLUE,   f"{r['pqvf_b32_extra_kb']:.0f}"),
            (r["pqvf_b64_extra_kb"],     C_TEAL,   f"{r['pqvf_b64_extra_kb']:.0f}"),
        ]
        for j, (v, col, lbl) in enumerate(vals):
            bh = max(2.5, (v / ymax) * ph)
            bx = cx - 1.5 * bw - 3 + j * (bw + 3)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y0 + ph - bh, bw, bh)
            ctx.fill()
            draw_text(ctx, bx + bw / 2, y0 + ph - bh - 3, lbl, size=6.8, bold=True, color=col, align="center")

        # Reduction callout badge
        red = r["reduction_vs_ea_b64"]
        draw_text(ctx, cx + 12, y0 + ph - 45, f"-{red:.0f}x", size=8.0, bold=True, color=C_TEAL, align="center")
        lbl_algo = r["algo"].replace("SLH-DSA-SHA2-", "SLH-DSA-")
        draw_text(ctx, cx, y0 + ph + 11, lbl_algo, size=8.0, bold=True, align="center")
        sub = "Default ext4: ENOSPC!" if r["ima_enospc_count"] > 0 else "Default ext4: 4KB/file"
        draw_text(ctx, cx, y0 + ph + 21, sub, size=6.6, color=C_RED if r["ima_enospc_count"] > 0 else C_GRAY, align="center")

    draw_legend(ctx, 72, y0 + ph + 38, [
        ("PQC-IMA (ext4 ea_inode)", C_RED, "box"),
        ("PQ-VeriFS (B=32, 0 ext blk)", C_BLUE, "box"),
        ("PQ-VeriFS (B=64, 0 ext blk)", C_TEAL, "box"),
    ], col_w=145, size=7.5)

    surf.finish()


# =============================================================================
# FIG 5: Exp 3 — End-to-End Verification Latency Comparison
# =============================================================================
def fig_exp3_latency():
    d = load_json("exp3_verify_latency.json")
    W, H = 540, 225
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp3_verify_latency.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    algos = d["algorithms"]
    x0, y0, pw, ph = 52, 30, 470, 145
    ymax = 680.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 170, 340, 510, 680], "Mean Verify Latency (us)",
              "End-to-End Per-File Verification Latency on RPi 5 microSD (256 Files, B = 64)")

    # Vanilla dashed reference line
    van = d["vanilla"]["mean_us"]
    vy = y0 + ph - (van / ymax) * ph
    ctx.save()
    ctx.set_source_rgb(*C_GRAY)
    ctx.set_line_width(1.0)
    ctx.set_dash([4, 3])
    ctx.move_to(x0, vy)
    ctx.line_to(x0 + pw, vy)
    ctx.stroke()
    ctx.restore()
    draw_text(ctx, x0 + pw - 3, vy - 3, f"Vanilla open+read ({van:.1f} us)", size=6.7, color=C_GRAY, align="right")

    short_names = ["ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-128s", "Hybrid"]
    gw = pw / len(algos)
    bw = 16
    for i, r in enumerate(algos):
        cx = x0 + (i + 0.5) * gw
        bars = [
            (r["pqc_ima"]["mean_us"],      C_RED),
            (r["fsverity_pqc"]["mean_us"], C_ORANGE),
            (r["pqvf_cold"]["mean_us"],    C_BLUE),
            (r["pqvf_warm"]["mean_us"],    C_TEAL),
        ]
        for j, (v, col) in enumerate(bars):
            bh = max(2.2, (v / ymax) * ph)
            bx = cx - 2 * bw - 3 + j * (bw + 2)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y0 + ph - bh, bw, bh)
            ctx.fill()
            if j in (0, 2):
                draw_text(ctx, bx + bw / 2, y0 + ph - bh - 3, f"{v:.0f}", size=6.3, bold=True, color=col, align="center")
            elif j == 3:
                draw_text(ctx, bx + bw / 2, y0 + ph - bh - 3, f"{v:.1f}", size=6.0, bold=True, color=col, align="center")

        draw_text(ctx, cx, y0 + ph + 11, short_names[i], size=7.3, bold=True, align="center")
        draw_text(ctx, cx, y0 + ph + 21, f"{r['cold_speedup_vs_ima']:.2f}x cold", size=6.6, color=C_BLUE, align="center")

    draw_legend(ctx, 56, y0 + ph + 38, [
        ("PQC-IMA", C_RED, "box"),
        ("fs-verity+PQC", C_ORANGE, "box"),
        ("PQ-VeriFS (Cold Pack)", C_BLUE, "box"),
        ("PQ-VeriFS (Warm ERVC)", C_TEAL, "box"),
    ], col_w=118, size=7.4)

    surf.finish()


# =============================================================================
# FIG 6: Exp 3B — Pack-Size Sensitivity (Latency & Storage U-Curve)
# =============================================================================
def fig_exp3b_sensitivity():
    d = load_json("exp3_verify_latency.json")["pack_sensitivity"]
    W, H = 560, 215
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp3b_pack_sensitivity.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    Bs = [1, 4, 8, 16, 32, 64, 128, 256]
    algos = [
        ("ML-DSA-65",         C_BLUE),
        ("ML-DSA-87",         C_RED),
        ("SLH-DSA-SHA2-128s", C_TEAL),
    ]

    # Panel (a): Cold verify latency vs pack size B
    x0, y0, pw, ph = 48, 30, 222, 136
    ymax = 760.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 190, 380, 570, 760], "Cold Verify Latency (us/file)", "(a) Amortization vs Merkle Overhead")

    # Highlight sweet spot B = 16..64
    sx1 = x0 + (3 / 7.0) * (pw - 16) + 8
    sx2 = x0 + (5 / 7.0) * (pw - 16) + 8
    ctx.set_source_rgba(0.11, 0.62, 0.56, 0.12)
    ctx.rectangle(sx1 - 6, y0, (sx2 - sx1) + 12, ph)
    ctx.fill()
    draw_text(ctx, (sx1 + sx2) / 2, y0 + 11, "Sweet Spot", size=6.6, bold=True, color=C_TEAL, align="center")
    draw_text(ctx, (sx1 + sx2) / 2, y0 + 20, "(B = 16..64)", size=6.4, bold=True, color=C_TEAL, align="center")

    for algo_name, col in algos:
        pts = [r for r in d if r["algo"] == algo_name]
        ctx.set_source_rgb(*col)
        ctx.set_line_width(1.6)
        for i, r in enumerate(pts):
            px = x0 + 8 + (i / 7.0) * (pw - 16)
            py = y0 + ph - (r["cold_mean_us"] / ymax) * ph
            if i == 0:
                ctx.move_to(px, py)
            else:
                ctx.line_to(px, py)
        ctx.stroke()
        for i, r in enumerate(pts):
            px = x0 + 8 + (i / 7.0) * (pw - 16)
            py = y0 + ph - (r["cold_mean_us"] / ymax) * ph
            ctx.arc(px, py, 2.5, 0, 2 * math.pi)
            ctx.fill()

    for i, b in enumerate(Bs):
        px = x0 + 8 + (i / 7.0) * (pw - 16)
        draw_text(ctx, px, y0 + ph + 11, str(b), size=7.2, align="center")
    draw_text(ctx, x0 + pw / 2, y0 + ph + 23, "Pack Size B (files per PQC signature)", size=7.6, bold=True, align="center")

    # Panel (b): Storage bytes per file (log10 scale) vs pack size B
    x1, y1, pw1, ph1 = 318, 30, 222, 136
    # Log10 y-axis from 10^1.8 (~63B) to 10^4 (10000B)
    ymin_l, ymax_l = 1.7, 4.0
    ctx.set_source_rgb(*C_BG)
    ctx.rectangle(x1, y1, pw1, ph1)
    ctx.fill()
    for tv, tlbl in [(100, "100"), (256, "256"), (1024, "1K"), (4096, "4K"), (8192, "8K")]:
        yy = y1 + ph1 - ((math.log10(tv) - ymin_l) / (ymax_l - ymin_l)) * ph1
        ctx.set_source_rgb(*C_LGRAY)
        ctx.set_line_width(0.6)
        ctx.move_to(x1, yy)
        ctx.line_to(x1 + pw1, yy)
        ctx.stroke()
        draw_text(ctx, x1 - 5, yy, tlbl, size=7.4, align="right", valign="middle")
    ctx.set_source_rgb(*C_DARK)
    ctx.set_line_width(0.9)
    ctx.move_to(x1, y1)
    ctx.line_to(x1, y1 + ph1)
    ctx.line_to(x1 + pw1, y1 + ph1)
    ctx.stroke()
    draw_text(ctx, x1 - 32, y1 + ph1 / 2, "Metadata (B/file, log)", size=8.2, bold=True, align="center", valign="middle", angle=-math.pi / 2)
    draw_text(ctx, x1 + pw1 / 2, y1 - 9, "(b) Metadata Footprint vs Pack Size", size=9.2, bold=True, color=C_NAVY, align="center")

    for algo_name, col in algos:
        pts = [r for r in d if r["algo"] == algo_name]
        ctx.set_source_rgb(*col)
        ctx.set_line_width(1.6)
        for i, r in enumerate(pts):
            px = x1 + 8 + (i / 7.0) * (pw1 - 16)
            py = y1 + ph1 - ((math.log10(max(r["bytes_per_file"], 64.0)) - ymin_l) / (ymax_l - ymin_l)) * ph1
            if i == 0:
                ctx.move_to(px, py)
            else:
                ctx.line_to(px, py)
        ctx.stroke()
        for i, r in enumerate(pts):
            px = x1 + 8 + (i / 7.0) * (pw1 - 16)
            py = y1 + ph1 - ((math.log10(max(r["bytes_per_file"], 64.0)) - ymin_l) / (ymax_l - ymin_l)) * ph1
            ctx.arc(px, py, 2.5, 0, 2 * math.pi)
            ctx.fill()

    for i, b in enumerate(Bs):
        px = x1 + 8 + (i / 7.0) * (pw1 - 16)
        draw_text(ctx, px, y1 + ph1 + 11, str(b), size=7.2, align="center")
    draw_text(ctx, x1 + pw1 / 2, y1 + ph1 + 23, "Pack Size B (files per PQC signature)", size=7.6, bold=True, align="center")

    draw_legend(ctx, 130, 206, [
        ("ML-DSA-65", C_BLUE, "line"),
        ("ML-DSA-87 (CNSA 2.0)", C_RED, "line"),
        ("SLH-DSA-SHA2-128s", C_TEAL, "line"),
    ], col_w=120, size=7.5)

    surf.finish()


# =============================================================================
# FIG 7: Exp 4 — Memory Pressure & Inode Eviction Re-Verification Storm
# =============================================================================
def fig_exp4_eviction():
    d = load_json("exp4_eviction_storm.json")["sweep"]
    W, H = 560, 215
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp4_eviction_storm.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Panel (a): PQC Re-Verification Count
    x0, y0, pw, ph = 52, 30, 218, 136
    ymax = 2800.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 700, 1400, 2100, 2800], "ML-DSA-87 Verifies", "(a) Re-Verification Storm Under RAM Pressure")

    for series, col in [("ima_pqc_verifies", C_RED), ("pqvf_pqc_verifies", C_TEAL)]:
        ctx.set_source_rgb(*col)
        ctx.set_line_width(1.8)
        for i, r in enumerate(d):
            px = x0 + 10 + (i / (len(d) - 1)) * (pw - 20)
            py = y0 + ph - (r[series] / ymax) * ph
            if i == 0:
                ctx.move_to(px, py)
            else:
                ctx.line_to(px, py)
        ctx.stroke()
        for i, r in enumerate(d):
            px = x0 + 10 + (i / (len(d) - 1)) * (pw - 20)
            py = y0 + ph - (r[series] / ymax) * ph
            ctx.arc(px, py, 2.8, 0, 2 * math.pi)
            ctx.fill()
            if i in (0, 2, 5):
                dy = -8 if series == "ima_pqc_verifies" else -8
                draw_text(ctx, px, py + dy, f"{r[series]}", size=6.8, bold=True, color=col, align="center")

    for i, r in enumerate(d):
        px = x0 + 10 + (i / (len(d) - 1)) * (pw - 20)
        draw_text(ctx, px, y0 + ph + 11, f"{r['pressure_pct']}%", size=7.2, align="center")
    draw_text(ctx, x0 + pw / 2, y0 + ph + 23, "VFS Inode Cache Eviction Pressure (%)", size=7.6, bold=True, align="center")

    # Panel (b): Total Workload Runtime (ms) & Speedup
    x1, y1, pw1, ph1 = 322, 30, 218, 136
    ymax1 = 1600.0
    draw_axes(ctx, x1, y1, pw1, ph1, ymax1, [0, 400, 800, 1200, 1600], "Total Runtime (ms)", "(b) End-to-End Runtime (4,096 Zipfian Opens)")

    gw = pw1 / len(d)
    bw = 13
    for i, r in enumerate(d):
        cx = x1 + (i + 0.5) * gw
        for j, (v, col) in enumerate([(r["ima_total_ms"], C_RED), (r["pqvf_total_ms"], C_TEAL)]):
            bh = max(2.0, (v / ymax1) * ph1)
            bx = cx - bw - 1 + j * (bw + 2)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y1 + ph1 - bh, bw, bh)
            ctx.fill()
        draw_text(ctx, cx, y1 + ph1 - (r["ima_total_ms"] / ymax1) * ph1 - 4, f"{r['speedup']:.1f}x", size=6.6, bold=True, color=C_NAVY, align="center")
        draw_text(ctx, cx, y1 + ph1 + 11, f"{r['pressure_pct']}%", size=7.2, align="center")
    draw_text(ctx, x1 + pw1 / 2, y1 + ph1 + 23, "VFS Inode Cache Eviction Pressure (%)", size=7.6, bold=True, align="center")

    draw_legend(ctx, 115, 206, [
        ("PQC-IMA (VFS iint-coupled)", C_RED, "box"),
        ("PQ-VeriFS (Fixed 64 KB ERVC, B=64)", C_TEAL, "box"),
    ], col_w=175, size=7.6)

    surf.finish()


# =============================================================================
# FIG 8: Exp 5 — Incremental OTA / Package Update Write Amplification & Latency
# =============================================================================
def fig_exp5_waf():
    d = load_json("exp5_update_waf.json")["updates"]
    W, H = 560, 215
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp5_update_waf.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Panel (a): Flash Metadata Bytes Written (KB, log10 scale)
    x0, y0, pw, ph = 52, 30, 218, 136
    ymin_l, ymax_l = 0.6, 3.7  # ~4 KB to ~5000 KB
    ctx.set_source_rgb(*C_BG)
    ctx.rectangle(x0, y0, pw, ph)
    ctx.fill()
    for tv, lbl in [(8, "8"), (32, "32"), (128, "128"), (512, "512"), (2048, "2048")]:
        yy = y0 + ph - ((math.log10(tv) - ymin_l) / (ymax_l - ymin_l)) * ph
        ctx.set_source_rgb(*C_LGRAY)
        ctx.set_line_width(0.6)
        ctx.move_to(x0, yy)
        ctx.line_to(x0 + pw, yy)
        ctx.stroke()
        draw_text(ctx, x0 - 5, yy, lbl, size=7.3, align="right", valign="middle")
    ctx.set_source_rgb(*C_DARK)
    ctx.set_line_width(0.9)
    ctx.move_to(x0, y0)
    ctx.line_to(x0, y0 + ph)
    ctx.line_to(x0 + pw, y0 + ph)
    ctx.stroke()
    draw_text(ctx, x0 - 34, y0 + ph / 2, "Metadata Written (KB, log)", size=8.0, bold=True, align="center", valign="middle", angle=-math.pi / 2)
    draw_text(ctx, x0 + pw / 2, y0 - 9, "(a) OTA Update Flash Write Volume", size=9.0, bold=True, color=C_NAVY, align="center")

    gw = pw / len(d)
    bw = 11
    for i, r in enumerate(d):
        cx = x0 + (i + 0.5) * gw
        vals = [(r["ima_written_kb"], C_RED), (r["diglim_written_kb"], C_ORANGE), (r["pqvf_written_kb"], C_TEAL)]
        for j, (v, col) in enumerate(vals):
            ly = max(ymin_l + 0.05, math.log10(max(v, 4.0)))
            bh = ((ly - ymin_l) / (ymax_l - ymin_l)) * ph
            bx = cx - 1.5 * bw - 2 + j * (bw + 2)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y0 + ph - bh, bw, bh)
            ctx.fill()
        draw_text(ctx, cx, y0 + ph + 11, f"k={r['updated_files']}", size=7.3, bold=True, align="center")
        draw_text(ctx, cx, y0 + ph + 21, f"-{r['write_reduction_vs_ima']:.0f}x", size=6.5, color=C_TEAL, align="center")

    # Panel (b): Update Commit Latency (ms, log10 scale)
    x1, y1, pw1, ph1 = 322, 30, 218, 136
    ymin_t, ymax_t = 0.5, 3.5  # ~3ms to ~3160ms
    ctx.set_source_rgb(*C_BG)
    ctx.rectangle(x1, y1, pw1, ph1)
    ctx.fill()
    for tv, lbl in [(5, "5"), (20, "20"), (100, "100"), (500, "500"), (2000, "2000")]:
        yy = y1 + ph1 - ((math.log10(tv) - ymin_t) / (ymax_t - ymin_t)) * ph1
        ctx.set_source_rgb(*C_LGRAY)
        ctx.set_line_width(0.6)
        ctx.move_to(x1, yy)
        ctx.line_to(x1 + pw1, yy)
        ctx.stroke()
        draw_text(ctx, x1 - 5, yy, lbl, size=7.3, align="right", valign="middle")
    ctx.set_source_rgb(*C_DARK)
    ctx.set_line_width(0.9)
    ctx.move_to(x1, y1)
    ctx.line_to(x1, y1 + ph1)
    ctx.line_to(x1 + pw1, y1 + ph1)
    ctx.stroke()
    draw_text(ctx, x1 - 34, y1 + ph1 / 2, "Update Latency (ms, log)", size=8.0, bold=True, align="center", valign="middle", angle=-math.pi / 2)
    draw_text(ctx, x1 + pw1 / 2, y1 - 9, "(b) OTA Sign + fdatasync Commit Time", size=9.0, bold=True, color=C_NAVY, align="center")

    for i, r in enumerate(d):
        cx = x1 + (i + 0.5) * gw
        vals = [(r["ima_ms"], C_RED), (r["diglim_ms"], C_ORANGE), (r["pqvf_ms"], C_TEAL)]
        for j, (v, col) in enumerate(vals):
            ly = max(ymin_t + 0.05, math.log10(max(v, 3.5)))
            bh = ((ly - ymin_t) / (ymax_t - ymin_t)) * ph1
            bx = cx - 1.5 * bw - 2 + j * (bw + 2)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y1 + ph1 - bh, bw, bh)
            ctx.fill()
        draw_text(ctx, cx, y1 + ph1 + 11, f"k={r['updated_files']}", size=7.3, bold=True, align="center")
        draw_text(ctx, cx, y1 + ph1 + 21, f"{r['ima_ms']/r['pqvf_ms']:.1f}x", size=6.5, color=C_BLUE, align="center")

    draw_legend(ctx, 88, 206, [
        ("PQC-IMA (ea_inode)", C_RED, "box"),
        ("DIGLIM (Full List Rewrite)", C_ORANGE, "box"),
        ("PQ-VeriFS (Dual-Tier Log/Pack)", C_TEAL, "box"),
    ], col_w=138, size=7.4)

    surf.finish()


# =============================================================================
# FIG 9: Exp 6 — Sustained Verification Throughput, CPU & Thermal Profile
# =============================================================================
def fig_exp6_sustained():
    d = load_json("exp6_cpu_thermal.json")["profiles"]
    W, H = 520, 210
    surf = cairo.PDFSurface(os.path.join(FIG_DIR, "exp6_sustained_perf.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Panel (a): Sustained Throughput (k ops/sec)
    x0, y0, pw, ph = 52, 30, 235, 134
    ymax = 52.0
    draw_axes(ctx, x0, y0, pw, ph, ymax, [0, 13, 26, 39, 52], "Throughput (k files/s)", "(a) Sustained Verification Throughput")
    gw = pw / len(d)
    bw = 22
    short = ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-128s"]
    for i, r in enumerate(d):
        cx = x0 + (i + 0.5) * gw
        v_ima = r["ima_ops_per_sec"] / 1000.0
        v_pq  = r["pqvf_ops_per_sec"] / 1000.0
        for j, (v, col) in enumerate([(v_ima, C_RED), (v_pq, C_TEAL)]):
            bh = max(2.5, (v / ymax) * ph)
            bx = cx - bw - 2 + j * (bw + 4)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y0 + ph - bh, bw, bh)
            ctx.fill()
            draw_text(ctx, bx + bw / 2, y0 + ph - bh - 3, f"{v:.1f}k", size=6.6, bold=True, color=col, align="center")
        draw_text(ctx, cx, y0 + ph + 11, short[i], size=7.5, bold=True, align="center")
        draw_text(ctx, cx, y0 + ph + 21, f"({r['throughput_gain']:.1f}x gain)", size=6.7, color=C_TEAL, align="center")

    # Panel (b): CPU Utilization (%) & SoC Temperature (C)
    x1, y1, pw1, ph1 = 335, 30, 170, 134
    ymax1 = 50.0
    draw_axes(ctx, x1, y1, pw1, ph1, ymax1, [0, 10, 20, 30, 40, 50], "CPU (%) / SoC Temp (C)", "(b) CPU Util & Thermal Stability")
    gw1 = pw1 / len(d)
    bw1 = 14
    for i, r in enumerate(d):
        cx = x1 + (i + 0.5) * gw1
        vals = [
            (r["ima_cpu_pct"],    C_RED),
            (r["pqvf_cpu_pct"],   C_BLUE),
            (r["pqvf_temp_end_c"], C_ORANGE),
        ]
        for j, (v, col) in enumerate(vals):
            bh = (v / ymax1) * ph1
            bx = cx - 1.5 * bw1 - 2 + j * (bw1 + 2)
            ctx.set_source_rgb(*col)
            ctx.rectangle(bx, y1 + ph1 - bh, bw1, bh)
            ctx.fill()
            draw_text(ctx, bx + bw1 / 2, y1 + ph1 - bh - 3, f"{v:.0f}", size=6.0, bold=True, color=col, align="center")
        draw_text(ctx, cx, y1 + ph1 + 11, short[i].replace("SLH-DSA-", "SLH-"), size=7.0, bold=True, align="center")

    draw_legend(ctx, 56, 200, [
        ("PQC-IMA", C_RED, "box"),
        ("PQ-VeriFS Throughput", C_TEAL, "box"),
        ("PQ-VeriFS CPU (%)", C_BLUE, "box"),
        ("RPi 5 SoC Temp (C)", C_ORANGE, "box"),
    ], col_w=112, size=7.3)

    surf.finish()


if __name__ == "__main__":
    fig_overall_architecture()
    fig_xattr_layout()
    fig_exp1_crypto()
    fig_exp2_storage()
    fig_exp3_latency()
    fig_exp3b_sensitivity()
    fig_exp4_eviction()
    fig_exp5_waf()
    fig_exp6_sustained()
    print("Generated 9 vector PDF figures in", FIG_DIR)
