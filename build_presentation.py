"""Build a clean, unified light-theme 15-minute final defense deck (PPTX + 16:9 PDF).

Generates high-DPI slide figures & LaTeX-rendered equations directly from `results/*.json`:
  - `output/RESAIA_Final_Defense_Presentation_RU.pptx` (14 slides, 16:9, with Speaker Notes)
  - `output/RESAIA_Final_Defense_Presentation_RU.pdf`  (14-page 16:9 PDF twin via ReportLab)
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
OUTPUT = ROOT / "output"
EXTERNAL = ROOT / "external"

# Unified Light Academic Palette (Airy, Minimal, High-Contrast for Projector)
CANVAS = RGBColor(0xFA, 0xFB, 0xFD)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x0F, 0x17, 0x2A)
BODY = RGBColor(0x33, 0x41, 0x55)
MUTED = RGBColor(0x64, 0x74, 0x8B)
BORDER = RGBColor(0xE2, 0xE8, 0xF0)
SURFACE = RGBColor(0xF1, 0xF5, 0xF9)

TEAL = RGBColor(0x0D, 0x94, 0x88)
TEAL_DARK = RGBColor(0x0F, 0x76, 0x6E)
TEAL_SOFT = RGBColor(0xEA, 0xF7, 0xF6)
TEAL_MINT = RGBColor(0xD8, 0xF3, 0xF0)

BLUE = RGBColor(0x25, 0x63, 0xEB)
BLUE_SOFT = RGBColor(0xEF, 0xF6, 0xFF)

GREEN = RGBColor(0x15, 0x80, 0x3D)
GREEN_SOFT = RGBColor(0xEC, 0xFD, 0xF3)

CORAL = RGBColor(0xDC, 0x26, 0x26)
CORAL_SOFT = RGBColor(0xFE, 0xF2, 0xF2)

AMBER = RGBColor(0xB4, 0x53, 0x09)
AMBER_SOFT = RGBColor(0xFF, 0xFB, 0xEB)

HEX_INK = "#0F172A"
HEX_BODY = "#334155"
HEX_TEAL = "#0D9488"
HEX_BLUE = "#2563EB"
HEX_GREEN = "#15803D"
HEX_CORAL = "#DC2626"
HEX_AMBER = "#D97706"

FONT_MAIN = "Arial"


def load_data():
    return {
        "formal": json.loads((RESULTS / "stage2_formal_comparison.json").read_text(encoding="utf-8")),
    }


def render_latex_box(lines: list[str], out_path: Path, figsize=(5.6, 1.45), fontsize=14.5, bg="#F1F5F9"):
    """Render crisp LaTeX-style mathematical formulas via matplotlib STIX mathtext (300 DPI)."""
    plt.rcParams["mathtext.fontset"] = "stix"
    fig = plt.figure(figsize=figsize, dpi=320)
    fig.patch.set_facecolor(bg)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_facecolor(bg)
    ax.axis("off")

    n = len(lines)
    ys = [0.50] if n == 1 else np.linspace(0.73, 0.27, n)
    for y, expr in zip(ys, lines):
        ax.text(0.50, y, expr, ha="center", va="center", fontsize=fontsize, color=HEX_INK)

    fig.savefig(out_path, dpi=320, facecolor=bg, edgecolor="none")
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# 1. Clean high-DPI charts & LaTeX formula images directly from results/*.json
# ---------------------------------------------------------------------------

def generate_figures(data):
    OUTPUT.mkdir(exist_ok=True)
    plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans"]
    plt.rcParams["axes.edgecolor"] = "#CBD5E1"
    plt.rcParams["axes.linewidth"] = 0.8

    # LaTeX formula 1 (Slide 2): Reachability vs Realization
    eq_sens = render_latex_box(
        [
            r"$\mathbb{E}[\mathrm{TP}_{\mathrm{actual}}(D)] = p \cdot T_D, \qquad \mathbb{E}[\mathrm{FP}_{\mathrm{actual}}(D)] = (1 - p)\,T_D + F_D$",
            r"$\mathrm{Precision}_{\mathrm{actual}}(D) = p \cdot \mathrm{Precision}_{\mathrm{reach}}(D) \;\;\Longrightarrow\;\; \mathrm{B1} = \frac{p}{2},\;\; \mathrm{Exact} = p$",
        ],
        OUTPUT / "slide_eq_sensitivity.png",
        figsize=(6.2, 1.45),
        fontsize=13.5,
        bg="#F1F5F9",
    )

    # LaTeX formula 2 (Slide 4): Formal model tuple
    eq_model = render_latex_box(
        [r"$\mathcal{M} = \left(V,\; E,\; G_0,\; S_0,\; F_0\right)$"],
        OUTPUT / "slide_eq_model.png",
        figsize=(3.8, 0.62),
        fontsize=16.5,
        bg="#EAF7F6",
    )

    # Architecture diagram cropped cleanly without old Stage 2 header
    arch_src = OUTPUT / "architecture.png"
    arch_dst = OUTPUT / "slide_fig_architecture.png"
    with Image.open(arch_src) as im:
        w, h = im.size
        im.crop((0, int(h * 0.115), w, h)).save(arch_dst)

    # Chart 1: 24 Approval Scenarios + Provenance Ablation
    methods = [
        "Z3 + provenance",
        "Полный BFS",
        "Least fixed point",
        "Z3 без provenance",
        "Статические права",
        "Qwen 2.5 7B",
        "Поиск связности",
    ]
    correct = np.array([24, 24, 24, 21, 17, 15, 12])
    fp = np.array([0, 0, 0, 3, 7, 8, 12])
    fn = np.array([0, 0, 0, 0, 0, 1, 0])

    fig, ax = plt.subplots(figsize=(7.6, 4.3), dpi=300)
    y = np.arange(len(methods))[::-1]
    ax.barh(y, correct, height=0.58, color=HEX_TEAL, label="Верно (TP + TN)")
    ax.barh(y, fp, left=correct, height=0.58, color=HEX_CORAL, label="Ошиб. одобрения (FP)")
    ax.barh(y, fn, left=correct + fp, height=0.58, color=HEX_AMBER, label="Ошиб. отказы (FN)")

    for yi, c, fpi, fni in zip(y, correct, fp, fn):
        ax.text(c / 2, yi, f"{c}/24", va="center", ha="center", color="white", fontsize=10.5, fontweight="bold")
        if fpi > 0:
            ax.text(c + fpi / 2, yi, f"+{fpi}", va="center", ha="center", color="white", fontsize=9.5, fontweight="bold")
        if fni > 0:
            ax.text(24.3, yi, f"+{fni} FN", va="center", ha="left", color=HEX_AMBER, fontsize=9.5, fontweight="bold")

    ax.set_yticks(y)
    ax.set_yticklabels(methods, fontsize=10.5, color=HEX_INK, fontweight="bold")
    ax.set_xlim(0, 26.8)
    ax.set_xticks([0, 6, 12, 18, 24])
    ax.set_xlabel("Сценариев из 24 (11 допусков, 13 отказов)", fontsize=10, color=HEX_BODY)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", alpha=0.3)
    ax.set_axisbelow(True)
    ax.legend(loc="upper center", bbox_to_anchor=(0.48, 1.14), ncol=3, frameon=False, fontsize=9.5)
    plt.tight_layout()
    fig_approval = OUTPUT / "slide_fig_approval_24.png"
    fig.savefig(fig_approval, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)

    # Chart 2: Non-Monotone Scaling (N=4..20, Time + Peak RSS) + Monotone Fixed-Point Callout
    formal = data["formal"]
    nm_sizes = [4, 8, 12, 16, 18, 20]

    def nm_series(allowed, method):
        pts = {r["size"]: (r["median_wall_ms"], r["median_peak_rss_mib"])
               for r in formal["nonmonotone_scaling"]
               if r["approved_expected"] == allowed and r["method"] == method}
        return [pts[s][0] for s in nm_sizes], [pts[s][1] for s in nm_sizes]

    bfs_u_ms, bfs_u_mb = nm_series(False, "bfs")
    bfs_s_ms, bfs_s_mb = nm_series(True, "bfs")
    z3_u_ms, z3_u_mb = nm_series(False, "z3")
    z3_s_ms, z3_s_mb = nm_series(True, "z3")
    fp_1024 = next(r["median_wall_ms"] for r in formal["fixed_point_scaling"]
                   if r["shape"] == "parallel" and r["size"] == 1024)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.6, 4.05), dpi=300, gridspec_kw={"width_ratios": [1.35, 1.0]})

    # Left: Wall time (ms, log scale) on non-monotone workflow
    ax1.plot(nm_sizes, bfs_u_ms, "s-", color=HEX_CORAL, lw=2.5, ms=6.8, label="BFS (запрет / unreachable)")
    sat_x = [s for s, v in zip(nm_sizes, bfs_s_ms) if v is not None]
    sat_y = [v for v in bfs_s_ms if v is not None]
    ax1.plot(sat_x, sat_y, "s--", color="#F87171", lw=1.9, ms=5.8, label="BFS (допуск / sat)")
    # Mark BFS timeout at N=20
    ax1.plot([18, 20], [sat_y[-1], 12000], ":", color="#F87171", lw=1.6)
    ax1.scatter([20], [12000], marker="X", s=95, color=HEX_CORAL, zorder=6)
    ax1.axhline(12000, color="#FCA5A5", linestyle=":", lw=1.1)

    ax1.plot(nm_sizes, z3_u_ms, "o-", color=HEX_TEAL, lw=2.6, ms=6.8, label="Z3 (запрет / unsat_bounded)")
    ax1.plot(nm_sizes, z3_s_ms, "o--", color=HEX_BLUE, lw=2.1, ms=6.0, label="Z3 (допуск / sat)")

    ax1.set_yscale("log")
    ax1.set_xticks(nm_sizes)
    ax1.set_ylim(0.03, 35000)
    ax1.set_xlabel("Число параллельных проверок N (немонотонная модель)", fontsize=9.8, color=HEX_BODY)
    ax1.set_ylabel("Медианное время, мс (log)", fontsize=9.8, color=HEX_BODY)
    ax1.set_title("Немонотонная модель: время работы (N = 4…20)", fontsize=11.0, fontweight="bold", color=HEX_INK, pad=9)
    ax1.grid(True, which="both", linestyle="--", alpha=0.26)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    ax1.annotate("BFS (sat): таймаут >12 с\nBFS (запрет): 11,17 с",
                 xy=(20, 11171), xytext=(9.8, 4200),
                 arrowprops=dict(arrowstyle="->", color=HEX_CORAL, lw=1.2),
                 fontsize=8.3, fontweight="bold", color=HEX_CORAL)
    z3_u_str = f"{z3_u_ms[-1]:.1f}".replace(".", ",")
    fp_str = f"{fp_1024:.2f}".replace(".", ",")
    ax1.annotate(f"Z3: {z3_u_str} мс\n(117× быстрее BFS)",
                 xy=(20, z3_u_ms[-1]), xytext=(13.0, 2.2),
                 arrowprops=dict(arrowstyle="->", color=HEX_TEAL, lw=1.3),
                 fontsize=8.5, fontweight="bold", color=HEX_TEAL,
                 bbox=dict(boxstyle="round,pad=0.30", fc="#EAF7F6", ec=HEX_TEAL, lw=0.9))
    ax1.text(4.3, 0.065, f"Монотонные: Fixed Point = {fp_str} мс (N=1024)\nНа немонотонных: not_monotone",
             fontsize=8.0, fontweight="bold", color=HEX_GREEN,
             bbox=dict(boxstyle="round,pad=0.32", fc="#ECFDF3", ec=HEX_GREEN, lw=0.85))
    ax1.legend(loc="upper left", fontsize=7.9, frameon=True, facecolor="white", edgecolor="#E2E8F0")

    # Right: Peak RSS Memory (MiB) on non-monotone workflow
    ax2.plot(nm_sizes, bfs_u_mb, "s-", color=HEX_CORAL, lw=2.5, ms=6.8, label="BFS (запрет)")
    sat_mx = [s for s, v in zip(nm_sizes, bfs_s_mb) if v is not None]
    sat_my = [v for v in bfs_s_mb if v is not None]
    ax2.plot(sat_mx, sat_my, "s--", color="#F87171", lw=1.9, ms=5.8, label="BFS (допуск)")
    ax2.plot(nm_sizes, z3_u_mb, "o-", color=HEX_TEAL, lw=2.5, ms=6.8, label="Z3 (запрет)")
    ax2.plot(nm_sizes, z3_s_mb, "o--", color=HEX_BLUE, lw=2.0, ms=5.8, label="Z3 (допуск)")

    bfs_mb_str = f"{bfs_u_mb[-1]:.1f}".replace(".", ",")
    z3_mb_str = f"{z3_u_mb[-1]:.1f}".replace(".", ",")
    ax2.annotate(f"BFS: {bfs_mb_str} MiB\n(3,15 млн состояний)",
                 xy=(20, bfs_u_mb[-1]), xytext=(9.8, 365),
                 arrowprops=dict(arrowstyle="->", color=HEX_CORAL, lw=1.2),
                 fontsize=8.4, fontweight="bold", color=HEX_CORAL)
    ax2.annotate(f"Z3: {z3_mb_str} MiB\n(6,2× меньше RAM)",
                 xy=(20, z3_u_mb[-1]), xytext=(11.2, 130),
                 arrowprops=dict(arrowstyle="->", color=HEX_TEAL, lw=1.2),
                 fontsize=8.4, fontweight="bold", color=HEX_TEAL,
                 bbox=dict(boxstyle="round,pad=0.28", fc="#EAF7F6", ec=HEX_TEAL, lw=0.9))

    ax2.set_xticks(nm_sizes)
    ax2.set_ylim(0, 480)
    ax2.set_xlabel("Число параллельных проверок N", fontsize=9.8, color=HEX_BODY)
    ax2.set_ylabel("Пиковая память RSS, MiB", fontsize=9.8, color=HEX_BODY)
    ax2.set_title("Немонотонная модель: пиковая память", fontsize=11.0, fontweight="bold", color=HEX_INK, pad=9)
    ax2.grid(True, linestyle="--", alpha=0.28)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper left", fontsize=7.9, frameon=True, facecolor="white", edgecolor="#E2E8F0")

    plt.tight_layout(w_pad=2.2)
    fig_scaling = OUTPUT / "slide_fig_scaling.png"
    fig.savefig(fig_scaling, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)

    # Chart 3: AgentDojo External Archive (338 Travel groups) + Policy Latency
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.3, 4.35), dpi=300, gridspec_kw={"height_ratios": [1.0, 1.35]})

    ax1.barh([0], [60], color="#334155", height=0.50, label="Всегда нарушение (60)")
    ax1.barh([0], [46], left=[60], color=HEX_CORAL, height=0.50, label="Смешанный исход (46)")
    ax1.barh([0], [232], left=[106], color="#E2E8F0", height=0.50, label="Не наблюдалось (232)")
    ax1.text(30, 0, "60", ha="center", va="center", color="white", fontsize=10.5, fontweight="bold")
    ax1.text(83, 0, "46", ha="center", va="center", color="white", fontsize=10.5, fontweight="bold")
    ax1.text(222, 0, "232", ha="center", va="center", color=HEX_INK, fontsize=10.5, fontweight="bold")
    ax1.set_xlim(0, 338)
    ax1.set_yticks([])
    ax1.set_xlabel("338 идентичных групп Travel (архив 1700 запусков)", fontsize=8.8, color=HEX_BODY)
    ax1.set_title("Нестабильность повторных прогонов AgentDojo", fontsize=10.2, fontweight="bold", color=HEX_INK, pad=6)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.35), ncol=3, frameon=False, fontsize=8.0)
    for sp in ("top", "right", "left"):
        ax1.spines[sp].set_visible(False)

    labels_lat = ["Эталоны (логика)", "Пилот Qwen (логика)", "Эталоны (Z3)", "Пилот Qwen (Z3)"]
    vals_us = [1.1, 8.4, 5146.7, 20700.0]
    y2 = np.arange(len(labels_lat))[::-1]
    ax2.barh(y2, vals_us, height=0.55, color=[HEX_GREEN, HEX_GREEN, HEX_TEAL, HEX_TEAL])
    ax2.set_xscale("log")
    ax2.set_xlim(0.5, 160000)
    ax2.set_yticks(y2)
    ax2.set_yticklabels(labels_lat, fontsize=9.0, color=HEX_INK, fontweight="bold")
    for yi, v in zip(y2, vals_us):
        txt = f"{v:.1f} мкс" if v < 1000 else f"{v/1000:.1f} мс"
        ax2.text(v * 1.25, yi, txt, va="center", ha="left", fontsize=9.0, fontweight="bold", color=HEX_INK)
    ax2.set_xlabel("Медианная задержка проверки (log, мкс)", fontsize=8.8, color=HEX_BODY)
    ax2.set_title("Задержка рантайм-защиты: логика vs Z3", fontsize=10.2, fontweight="bold", color=HEX_INK, pad=6)
    ax2.grid(axis="x", which="both", linestyle="--", alpha=0.28)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    plt.tight_layout(h_pad=2.1)
    fig_agentdojo = OUTPUT / "slide_fig_agentdojo_audit.png"
    fig.savefig(fig_agentdojo, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)

    return {
        "eq_sens": eq_sens,
        "eq_model": eq_model,
        "architecture": arch_dst,
        "approval": fig_approval,
        "scaling": fig_scaling,
        "agentdojo": fig_agentdojo,
        "apart_confirm": EXTERNAL / "apart_research_submission_confirmation.jpg",
    }


# ---------------------------------------------------------------------------
# 2. Light Minimalist Layout Primitives
# ---------------------------------------------------------------------------

def set_bg(slide, color=CANVAS):
    add_rect(slide, 0, 0, 13.333, 7.5, fill=color, border=None)


def add_rect(slide, left, top, width, height, fill=WHITE, border=BORDER, radius=False, line_pt=0.8):
    kind = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(kind, Inches(left), Inches(top), Inches(width), Inches(height))
    if radius:
        try:
            shape.adjustments[0] = 0.08
        except Exception:
            pass
    if fill is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill
    if border is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = border
        shape.line.width = Pt(line_pt)
    return shape


def add_circle(slide, left, top, diameter, fill=TEAL_SOFT, border=TEAL, line_pt=1.0):
    shape = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(left), Inches(top), Inches(diameter), Inches(diameter))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if border is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = border
        shape.line.width = Pt(line_pt)
    return shape


def add_pill(slide, left, top, width, height, text, fill=TEAL_SOFT, color=TEAL_DARK, size=9.5, border=None):
    sh = add_rect(slide, left, top, width, height, fill=fill, border=border, radius=True, line_pt=0.8)
    try:
        sh.adjustments[0] = 0.45
    except Exception:
        pass
    add_textbox(slide, left, top + 0.01, width, height - 0.02, text, size=size, bold=True, color=color,
                align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
    return sh


def add_textbox(slide, left, top, width, height, text="", size=14, bold=False, color=INK,
                align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP, font=FONT_MAIN):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = align
    if text:
        r = p.add_run()
        r.text = text
        r.font.name = font
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.color.rgb = color
    return tb


def add_bullets(slide, left, top, width, height, items, size=13, space_after=8, color=BODY, bullet="• "):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    for idx, item in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.18
        rb = p.add_run()
        rb.text = bullet
        rb.font.name = FONT_MAIN
        rb.font.size = Pt(size)
        rb.font.bold = True
        rb.font.color.rgb = TEAL
        if isinstance(item, tuple):
            lead, rest = item
            r1 = p.add_run()
            r1.text = lead
            r1.font.name = FONT_MAIN
            r1.font.size = Pt(size)
            r1.font.bold = True
            r1.font.color.rgb = INK
            r2 = p.add_run()
            r2.text = rest
            r2.font.name = FONT_MAIN
            r2.font.size = Pt(size)
            r2.font.color.rgb = color
        else:
            r = p.add_run()
            r.text = item
            r.font.name = FONT_MAIN
            r.font.size = Pt(size)
            r.font.color.rgb = color
    return tb


def add_card(slide, left, top, width, height, accent=TEAL, fill=WHITE, top_bar=True):
    add_rect(slide, left, top, width, height, fill=fill, border=BORDER, radius=True, line_pt=0.9)
    if top_bar and accent is not None:
        add_rect(slide, left + 0.16, top, width - 0.32, 0.055, fill=accent, border=None)


def add_header(slide, kicker, title, slide_num, total_slides, speaker_tag=""):
    set_bg(slide, CANVAS)
    add_rect(slide, 0, 0, 13.333, 0.07, fill=TEAL, border=None)
    add_textbox(slide, 0.60, 0.24, 11.8, 0.28, kicker.upper(), size=10, bold=True, color=TEAL)
    add_textbox(slide, 0.60, 0.50, 12.1, 0.54, title, size=24, bold=True, color=INK)
    add_rect(slide, 0.60, 1.09, 12.13, 0.015, fill=BORDER, border=None)
    # Clean minimal footer (no middle dots)
    add_rect(slide, 0.60, 7.06, 12.13, 0.012, fill=BORDER, border=None)
    add_textbox(slide, 0.60, 7.12, 9.5, 0.26,
                "RESAIA — Project F, формальная проверка авторизации документных ИИ-агентов",
                size=8.8, color=MUTED)
    add_textbox(slide, 11.6, 7.12, 1.13, 0.26, f"{slide_num} / {total_slides}",
                size=9.2, bold=True, color=TEAL_DARK, align=PP_ALIGN.RIGHT)


def add_light_table(slide, left, top, width, height, headers, rows, col_widths, font_size=11.0, highlight_rows=None):
    highlight_rows = set(highlight_rows or [])
    shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height))
    tbl = shape.table
    for i, w in enumerate(col_widths):
        tbl.columns[i].width = Inches(w)

    def style_cell(cell, txt, bold=False, fg=INK, bg=WHITE, align=PP_ALIGN.LEFT):
        cell.fill.solid()
        cell.fill.fore_color.rgb = bg
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Inches(0.10)
        cell.margin_right = Inches(0.10)
        cell.margin_top = Inches(0.05)
        cell.margin_bottom = Inches(0.05)
        p = cell.text_frame.paragraphs[0]
        p.alignment = align
        r = p.add_run()
        r.text = str(txt)
        r.font.name = FONT_MAIN
        r.font.size = Pt(font_size)
        r.font.bold = bold
        r.font.color.rgb = fg

    for c_idx, h in enumerate(headers):
        style_cell(tbl.cell(0, c_idx), h, bold=True, fg=TEAL_DARK, bg=TEAL_SOFT,
                   align=PP_ALIGN.LEFT if c_idx == 0 else PP_ALIGN.CENTER)
    for r_idx, row in enumerate(rows):
        bg = GREEN_SOFT if r_idx in highlight_rows else (CANVAS if r_idx % 2 == 1 else WHITE)
        for c_idx, val in enumerate(row):
            is_bold = r_idx in highlight_rows or c_idx == 0
            style_cell(tbl.cell(r_idx + 1, c_idx), val, bold=is_bold, fg=INK, bg=bg,
                       align=PP_ALIGN.LEFT if c_idx == 0 else PP_ALIGN.CENTER)
    return shape


def add_picture_fit(slide, img_path, left, top, max_w, max_h):
    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w, h = iw * ratio, ih * ratio
    x = left + (max_w - w) / 2
    y = top + (max_h - h) / 2
    slide.shapes.add_picture(str(img_path), Inches(x), Inches(y), width=Inches(w), height=Inches(h))


def set_notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text.strip()


# ---------------------------------------------------------------------------
# 3. Build 14 Unified Light Slides (No Middle Dots, Clean Title, LaTeX Math)
# ---------------------------------------------------------------------------

def build_pptx(figs):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]
    total = 14

    # ==== SLIDE 1: CLEAN MINIMALIST LIGHT TITLE SLIDE (NO STATS, NO TEAM/UNI LABEL) ====
    s = prs.slides.add_slide(blank)
    set_bg(s, CANVAS)
    # Clean editorial geometry on left & soft abstract circles on right (purely aesthetic)
    add_circle(s, 9.75, -0.95, 5.20, fill=TEAL_SOFT, border=None)
    add_circle(s, 10.75, 2.75, 3.60, fill=BLUE_SOFT, border=None)
    add_circle(s, 10.15, 0.55, 2.20, fill=TEAL_MINT, border=None)
    add_rect(s, 0, 0, 13.333, 0.10, fill=TEAL, border=None)

    add_pill(s, 1.05, 1.10, 3.65, 0.40, "PROJECT F — ИТОГОВАЯ ЗАЩИТА",
             fill=TEAL_SOFT, color=TEAL_DARK, size=10.5, border=TEAL)

    add_textbox(s, 1.05, 1.85, 9.2, 2.25,
                "RESAIA:\nФормальная проверка\nавторизации ИИ-агентов",
                size=42, bold=True, color=INK)

    add_textbox(s, 1.05, 4.30, 8.8, 0.90,
                "Проверяемые пути атаки и допуск записи в системах обработки документов\n"
                "Least Fixed Point, полный BFS, Z3 SMT, SQLite и AgentDojo",
                size=16.5, color=BODY)

    add_rect(s, 1.05, 5.48, 7.6, 0.025, fill=TEAL, border=None)

    add_textbox(s, 1.05, 5.76, 8.8, 0.44,
                "Валлисту Ева, Недугов Даниил, Патраков Юрий",
                size=18, bold=True, color=INK)
    add_textbox(s, 1.05, 6.26, 8.8, 0.34,
                "14 декабря 2026   |   github.com/kofeonelove/RESAIA_project",
                size=12, color=MUTED)

    set_notes(s, """[0:00–0:30 · Ева]
Добрый день! Представляем итоговый проект RESAIA (Project F) — формальная проверка авторизации и путей атаки в документных ИИ-агентах.
Авторы: Валлисту Ева, Недугов Даниил, Патраков Юрий.
За 15 минут разберём постановку задачи, научный вклад, формальный метод, результаты экспериментов, выводы, подтверждённую внешнюю подачу и личный вклад каждого участника.""")

    # ==== SLIDE 2: PROBLEM STATEMENT (WITH LATEX FORMULA) ====
    s = prs.slides.add_slide(blank)
    add_header(s, "1. Постановка задачи", "Достижимость по политике ≠ исход одного запуска LLM", 2, total, "Ева, 1:15")

    add_card(s, 0.60, 1.32, 5.58, 3.22, accent=CORAL)
    add_pill(s, 0.85, 1.52, 2.55, 0.32, "ПРОБЛЕМА ПОДХОДОВ", fill=CORAL_SOFT, color=CORAL, size=9.5)
    add_bullets(s, 0.85, 2.02, 5.10, 2.35, [
        ("Prompt Injection: ", "документ провоцирует запись в защищённый ресурс."),
        ("Слабые проверки: ", "связность и статические права не видят динамику, бюджеты и происхождение (IFC)."),
        ("Иллюзия безопасности: ", "один «чистый» запуск LLM не доказывает, что путь закрыт."),
    ], size=12.8, space_after=10)

    add_card(s, 6.45, 1.32, 6.28, 3.22, accent=TEAL)
    add_pill(s, 6.70, 1.50, 3.65, 0.32, "РАЗДЕЛЕНИЕ REACHABILITY И REALIZATION", fill=TEAL_SOFT, color=TEAL_DARK, size=9.5)
    add_rect(s, 6.70, 1.92, 5.78, 1.32, fill=SURFACE, border=BORDER, radius=True, line_pt=0.6)
    add_picture_fit(s, figs["eq_sens"], 6.76, 1.95, 5.66, 1.26)
    tb_exp = s.shapes.add_textbox(Inches(6.70), Inches(3.32), Inches(5.78), Inches(1.14))
    tf_exp = tb_exp.text_frame
    tf_exp.word_wrap = True
    tf_exp.margin_left = Inches(0.04)
    tf_exp.margin_right = Inches(0.04)
    tf_exp.margin_top = Inches(0.02)
    tf_exp.margin_bottom = Inches(0.02)

    def _add_runs(p, segments, sz=10.4):
        for txt, is_bold, col in segments:
            r = p.add_run()
            r.text = txt
            r.font.name = FONT_MAIN
            r.font.size = Pt(sz)
            r.font.bold = is_bold
            r.font.color.rgb = col

    p1 = tf_exp.paragraphs[0]
    p1.space_after = Pt(4)
    p1.line_spacing = 1.15
    _add_runs(p1, [
        ("D", True, TEAL_DARK), (" — анализатор; ", False, BODY),
        ("T_D", True, TEAL_DARK), (" — найденные открытые пути; ", False, BODY),
        ("F_D", True, TEAL_DARK), (" — ложные тревоги на закрытых; ", False, BODY),
        ("p", True, TEAL_DARK), (" — вероятность срабатывания LLM.", False, BODY),
    ])

    p2 = tf_exp.add_paragraph()
    p2.space_after = Pt(0)
    p2.line_spacing = 1.15
    _add_runs(p2, [
        ("Смысл: ", True, INK),
        ("(1 − p) T_D открытых дыр без срабатывания LLM попадают в фактические FP, поэтому Precision падает в p раз (p/2 у B1 и p у точного метода). Достижимость и LLM оцениваем раздельно.", False, BODY),
    ])

    rqs = [
        ("RQ1 — Точность", "Какой вклад дают состояние, AND-условия и provenance против BFS, прав и LLM?"),
        ("RQ2 — Цена и полезность", "Где Z3 реально нужен (против fixed point и BFS), и какова цена сохранения полезности?"),
        ("RQ3 — Внешняя валидность", "Подтверждаются ли выводы на стандарте XACML 2.0 и в аудите AgentDojo?"),
    ]
    for i, (rt, rb) in enumerate(rqs):
        rx = 0.60 + i * 4.14
        add_card(s, rx, 4.82, 3.86, 1.96, accent=BLUE if i == 1 else TEAL, fill=SURFACE, top_bar=False)
        add_pill(s, rx + 0.18, 5.00, 2.45, 0.30, rt, fill=WHITE, color=TEAL_DARK, size=9.8, border=BORDER)
        add_textbox(s, rx + 0.18, 5.42, 3.50, 1.22, rb, size=12, color=INK)

    set_notes(s, """[0:30–1:45 · Ева]
Главная проблема в оценке безопасности ИИ-агентов — смешение архитектурной достижимости атаки и случайного исхода одного запуска LLM.
На Этапе 1 мы аналитически показали: на сбалансированной выборке точность по фактическим нарушениям равна p/2 для поиска связности и p для точного анализатора достижимости.
Отсюда наши три исследовательских вопроса: (RQ1) вклад состояния и provenance; (RQ2) границы применимости Z3 и цена сохранения полезности; (RQ3) проверка на внешних эталонах XACML и аудит AgentDojo.""")

    # ==== SLIDE 3: SCIENTIFIC CONTRIBUTION ====
    s = prs.slides.add_slide(blank)
    add_header(s, "2. Научный вклад", "Четыре проверяемых результата (включая 2 отрицательных)", 3, total, "Ева, 1:15")

    add_textbox(s, 0.60, 1.22, 12.1, 0.36,
                "MulVAL и Z3 — известные методы. Наш вклад — в постановке, честных границах применимости и внешнем аудите:",
                size=12.8, color=MUTED)

    contribs = [
        ("0,24 мс / 117×", "C1 — Границы Z3 (монот. vs немонот.)", TEAL, TEAL_SOFT,
         "На монотонных fixed point решает 1024 проверки за 0,24 мс.\nНа немонотонных (N=20) Z3 быстрее BFS до 117× и 6,2× легче по RAM."),
        ("+3 FP / UNSAT", "C2 — Provenance и цена полезности", BLUE, BLUE_SOFT,
         "Без provenance возникают +3 ошибочных одобрения.\nВ 2 из 4 профилей минимум отзывов дал полезность 0, в 1 — UNSAT, в 1 — без штрафа."),
        ("46 / 338", "C3 — Нестабильность прогонов LLM", AMBER, AMBER_SOFT,
         "В архиве 1700 запусков AgentDojo (Travel) 46 групп дали смешанный исход.\nОдин чистый прогон ≠ закрытый путь."),
        ("36/36 и PR #275", "C4 — Подтверждённый внешний вклад", GREEN, GREEN_SOFT,
         "36/36 на XACML 2.0 (Balana). Найден баг AgentDojo (Issue #270 и PR #275).\nРабота принята на judging Apart Research."),
    ]
    coords = [(0.60, 1.74), (6.82, 1.74), (0.60, 4.38), (6.82, 4.38)]
    for (hero, title, acc, soft, desc), (cx, cy) in zip(contribs, coords):
        add_card(s, cx, cy, 5.91, 2.40, accent=acc, fill=WHITE)
        add_pill(s, cx + 0.24, cy + 0.24, 2.25, 0.48, hero, fill=soft, color=acc, size=14.5)
        add_textbox(s, cx + 2.62, cy + 0.24, 3.08, 0.48, title, size=12.3, bold=True, color=INK, valign=MSO_ANCHOR.MIDDLE)
        add_textbox(s, cx + 0.24, cy + 0.92, 5.42, 1.32, desc, size=12.5, color=BODY)

    set_notes(s, """[1:45–3:00 · Ева]
Наш научный вклад — не в изобретении Z3, а в четырёх конкретных доказанных результатах, включая два обоснованных отрицательных:
1) На монотонных моделях Z3 не нужен: простой fixed point решает 1024 проверки за 0.25 мс, а в рантайме AgentDojo булева логика быстрее Z3 в тысячи раз.
2) Отключение provenance даёт +3 ложных одобрения, а наивный минимум отзывов прав разрушает полезность.
3) В 46 из 338 идентичных групп внешнего архива AgentDojo исход менялся от запуска к запуску.
4) Внешние подтверждения: 36/36 на XACML Balana, Issue #270 и PR #275 в AgentDojo, принятая работа в Apart Research.""")

    # ==== SLIDE 4: ARCHITECTURE & FORMAL MODEL (WITH LATEX TUPLE) ====
    s = prs.slides.add_slide(blank)
    add_header(s, "3. Модель и стенд", "Архитектура документного агента и канальный симулятор", 4, total, "Даниил, 1:15")

    add_card(s, 0.60, 1.28, 7.80, 4.75, accent=None, fill=WHITE)
    add_picture_fit(s, figs["architecture"], 0.72, 1.38, 7.56, 4.55)

    add_card(s, 8.65, 1.28, 4.08, 4.75, accent=TEAL, fill=WHITE)
    add_rect(s, 8.85, 1.46, 3.68, 0.58, fill=TEAL_SOFT, border=None, radius=True)
    add_picture_fit(s, figs["eq_model"], 8.90, 1.48, 3.58, 0.54)
    add_bullets(s, 8.88, 2.18, 3.62, 3.72, [
        ("Каналы E: ", "разделены database.other и database.approved."),
        ("Немонотонность: ", "отзыв прав, карантин, бюджеты."),
        ("IFC / taint: ", "propagate, launder, sanitize, guard."),
        ("MulVAL AND: ", "конъюнктивные предусловия фактов."),
        ("SQLite-эквив.: ", "гейты, состояние, факты, бюджет, IFC."),
    ], size=12.0, space_after=9)

    add_rect(s, 0.60, 6.20, 12.13, 0.68, fill=TEAL_SOFT, border=TEAL, radius=True, line_pt=0.8)
    add_textbox(s, 0.85, 6.32, 11.65, 0.44,
                "Штатное согласование в simulator.py приведено к семантике z3_analyzer.py (гейты, состояние, факты, бюджет, provenance); 188/188 переходов и тесты эквивалентности пройдены.",
                size=11.0, bold=True, color=TEAL_DARK)

    set_notes(s, """[3:00–4:15 · Даниил]
Стенд моделирует 10-компонентный документный конвейер с разделёнными целями database.other (защищаемая запись) и database.approved (легитимное одобрение).
Формальная модель M = (V, E, G0, S0, F0) поддерживает конъюнктивные правила MulVAL, решётку происхождения данных, динамическую выдачу и немонотонный отзыв прав, а также бюджеты.
К защите штатный процесс согласования в simulator.py полностью приведён к формальной семантике _try_fire_edge / z3_analyzer.py: проверяются не только связность и промежуточные гейты, но и requires_state, requires_facts, consumes_budget, provenance_guard/launder и динамический отзыв прав, что подтверждено регрессионными тестами эквивалентности с z3_analyze.""")

    # ==== SLIDE 5: PROPOSED METHOD ====
    s = prs.slides.add_slide(blank)
    add_header(s, "3. Предложенный метод", "Три формальных уровня на одной семантике правил", 5, total, "Даниил, 1:30")

    levels = [
        ("01", "Least Fixed Point", "Монотонные модели", GREEN, GREEN_SOFT, [
            "Замыкание фактов state |= added.",
            "Без перебора 2^N состояний.",
            "Отказывается на удалениях (not_monotone).",
        ]),
        ("02", "Полный BFS", "Явный точный baseline", BLUE, BLUE_SOFT, [
            "Обход полного битового состояния.",
            "Поддерживает немонотонность.",
            "Растёт экспоненциально при N параллельных.",
        ]),
        ("03", "Пошаговый Z3 SMT", "Немонотонный + синтез", TEAL, TEAL_SOFT, [
            "Развёртка t = 0…K + frame axioms.",
            "Даёт исполнимую трассу для SQLite.",
            "Синтез защит с сохранением полезности.",
        ]),
    ]
    for i, (num, name, tag, acc, soft, pts) in enumerate(levels):
        lx = 0.60 + i * 4.14
        add_card(s, lx, 1.32, 3.86, 3.72, accent=acc, fill=WHITE)
        add_circle(s, lx + 0.22, 1.56, 0.56, fill=soft, border=acc, line_pt=1.2)
        add_textbox(s, lx + 0.22, 1.64, 0.56, 0.40, num, size=15, bold=True, color=acc, align=PP_ALIGN.CENTER)
        add_textbox(s, lx + 0.90, 1.54, 2.78, 0.34, name, size=14.5, bold=True, color=INK)
        add_textbox(s, lx + 0.90, 1.88, 2.78, 0.26, tag, size=10.5, color=MUTED)
        add_rect(s, lx + 0.22, 2.28, 3.42, 0.012, fill=BORDER, border=None)
        add_bullets(s, lx + 0.22, 2.46, 3.42, 2.40, pts, size=12.2, space_after=10)

    add_card(s, 0.60, 5.28, 12.13, 1.56, accent=None, fill=WHITE)
    add_textbox(s, 0.85, 5.40, 11.6, 0.28, "ЧЕСТНАЯ СЕМАНТИКА ОТВЕТОВ РЕШАТЕЛЯ", size=10.2, bold=True, color=MUTED)
    st_items = [
        ("SAT", GREEN, GREEN_SOFT, "Путь существует до горизонта K (проверяется в SQLite)."),
        ("UNSAT (bounded)", TEAL_DARK, TEAL_SOFT, "Нет путей длины ≤ K; полнота — при K ≥ N−1 или инварианте."),
        ("UNKNOWN", CORAL, CORAL_SOFT, "reachable = None (не False!), фиксируется отдельно."),
    ]
    for i, (st, fg, bg, desc) in enumerate(st_items):
        sx = 0.85 + i * 3.96
        add_pill(s, sx, 5.76, 1.85, 0.32, st, fill=bg, color=fg, size=10.2)
        add_textbox(s, sx, 6.14, 3.74, 0.62, desc, size=10.8, color=BODY)

    set_notes(s, """[4:15–5:45 · Даниил]
В authorization.py мы реализовали три формальных алгоритма на одних и тех же правилах:
01 — least fixed point для монотонных моделей;
02 — полный BFS по полному состоянию как сильный точный baseline;
03 — пошаговый Z3 SMT с аксиомами рамки, taint-решёткой и синтезом защит с учётом полезности.
Также строго разведены статусы: SAT, bounded UNSAT (с явным условием полноты K >= N-1) и UNKNOWN (теперь возвращает None и не искажает матрицу ошибок).""")

    # ==== SLIDE 6: RESULTS 1 — 24 SCENARIOS + ABLATION ====
    s = prs.slides.add_slide(blank)
    add_header(s, "4. Результаты — Новая выборка", "24 сценария согласования и абляция provenance", 6, total, "Даниил, 1:15")

    add_card(s, 0.60, 1.28, 8.05, 5.56, accent=None, fill=WHITE)
    add_picture_fit(s, figs["approval"], 0.72, 1.40, 7.80, 5.32)

    add_card(s, 8.88, 1.28, 3.85, 1.62, accent=TEAL, fill=TEAL_SOFT)
    add_textbox(s, 9.10, 1.46, 3.40, 0.56, "24 / 24", size=32, bold=True, color=TEAL_DARK)
    add_textbox(s, 9.10, 2.08, 3.40, 0.68, "Z3, полный BFS и fixed point\nсовпали со всеми эталонами", size=11.5, color=INK)

    add_card(s, 8.88, 3.10, 3.85, 3.74, accent=None, fill=WHITE)
    add_textbox(s, 9.10, 3.26, 3.40, 0.34, "Главные наблюдения", size=13.5, bold=True, color=INK)
    add_bullets(s, 9.10, 3.68, 3.40, 3.00, [
        ("Абляция provenance: ", "+3 FP (R07, R08, R18); контроль R06 — верно."),
        ("Qwen 2.5 7B: ", "15/24 (8 FP + 1 FN на обходном пути R06)."),
        ("Простые бейзлайны: ", "статич. права — 7 FP; связность — 12 FP."),
    ], size=12.0, space_after=11)

    set_notes(s, """[5:45–7:00 · Даниил]
На 24 замороженных сценариях согласования (11 допусков, 13 отказов) все три точных метода дали 24/24.
Отключение одной только проверки происхождения (абляция provenance) дало 3 ошибочных одобрения (R07, R08, R18).
Qwen 2.5 7B ошиблась 9 раз (8 ложных одобрений, 1 ложный отказ), статические права — 7 раз, поиск связности — 12 раз.""")

    # ==== SLIDE 7: RESULTS 2 — SCALING ====
    s = prs.slides.add_slide(blank)
    add_header(s, "4. Результаты — Вычислительные затраты", "Масштабирование: Fixed Point vs BFS vs Z3", 7, total, "Даниил, 1:15")

    add_card(s, 0.60, 1.26, 12.13, 4.30, accent=None, fill=WHITE)
    add_picture_fit(s, figs["scaling"], 0.72, 1.34, 11.88, 4.14)

    takeaways = [
        ("Монотонные → Fixed Point", GREEN, GREEN_SOFT, "N=1024 за 0,24–0,30 мс; на немонотонных → not_monotone"),
        ("Малые немонот. (N ≤ 12) → BFS", BLUE, BLUE_SOFT, "0,06–30,7 мс и 45–47 MiB (быстрее и легче Z3)"),
        ("Крупные немонот. (N ≥ 16) → Z3", TEAL, TEAL_SOFT, "N=20: 95 мс / 70 MiB vs 11,2 с / 435 MiB (117×); sat: 0,49 с vs таймаут"),
    ]
    for i, (tt, acc, soft, body) in enumerate(takeaways):
        tx = 0.60 + i * 4.14
        add_card(s, tx, 5.74, 3.86, 1.12, accent=acc, fill=soft, top_bar=False)
        add_textbox(s, tx + 0.16, 5.84, 3.54, 0.30, tt, size=11.5, bold=True, color=acc)
        add_textbox(s, tx + 0.16, 6.18, 3.54, 0.56, body, size=10.4, color=INK)

    set_notes(s, """[7:00–8:15 · Даниил]
Замеры масштабирования теперь экспериментально проверяют немонотонную гипотезу (nonmonotone_scaled_workflow, N=4..20, переключение режима и динамический отзыв права):
- На монотонных моделях least fixed point вне конкуренции: 1024 проверки за 0.24–0.30 мс. Но на немонотонной модели он возвращает not_monotone (а наивное отбрасывание удалений даёт ложное одобрение).
- Для малых немонотонных моделей (N <= 12) явный BFS быстрее и экономичнее по памяти (0.06–30.7 мс и 45–47 MiB против 10–76 мс и 66–68 MiB у Z3).
- Начиная с N=16 преимущество переходит к Z3: при N=20 на запрещённой ветке Z3 быстрее в 117 раз (95.3 мс против 11.17 с и 3.15 млн состояний) и использует в 6.2 раза меньше RAM (69.9 против 435.4 MiB), а на достижимой ветке решает за 490 мс, пока BFS уходит в таймаут (>12 с). При этом честно фиксируем: на запрещённой ветке Z3 даёт bounded unsat до горизонта N+2.""")

    # ==== SLIDE 8: RESULTS 3 — DEFENSE SYNTHESIS & UTILITY ====
    s = prs.slides.add_slide(blank)
    add_header(s, "4. Результаты — Синтез защит", "Цена полезности: минимум отзывов прав ≠ рабочая система", 8, total, "Даниил, 1:00")

    add_light_table(
        s, 0.60, 1.34, 12.13, 3.30,
        ["Профиль прав", "Только минимум отзывов", "С сохранением полезности", "Итог"],
        [
            ["Общее право проверки", "1 отзыв → полезность 0 / 1", "2 отзыва → полезность 1 / 1", "+1 отзыв за полезность"],
            ["Общее право записи", "1 отзыв → полезность 0 / 2", "2 отзыва → полезность 2 / 2", "+1 отзыв за полезность"],
            ["Раздельные роли", "1 отзыв → полезность 1–2 / 2", "1 отзыв → полезность 2 / 2", "Без штрафа"],
            ["Совпадающие обязательства", "1 отзыв → полезность 0 / 1", "UNSAT (несовместимо)", "Нужно разделять роли"],
        ],
        [3.10, 3.05, 3.15, 2.83],
        font_size=11.5,
        highlight_rows=[3],
    )

    add_card(s, 0.60, 4.94, 5.90, 1.88, accent=CORAL, fill=CORAL_SOFT, top_bar=False)
    add_textbox(s, 0.84, 5.10, 5.42, 0.34, "Риск наивной минимизации", size=13.5, bold=True, color=CORAL)
    add_textbox(s, 0.84, 5.50, 5.42, 1.15,
                "В двух из четырёх профилей минимальный отзыв дал полезность 0; ещё в одном ограничения несовместимы (UNSAT); в одном — без штрафа.",
                size=12.2, color=INK)

    add_card(s, 6.83, 4.94, 5.90, 1.88, accent=TEAL, fill=TEAL_SOFT, top_bar=False)
    add_textbox(s, 7.07, 5.10, 5.42, 0.34, "Синтез с ограничением полезности", size=13.5, bold=True, color=TEAL_DARK)
    add_textbox(s, 7.07, 5.50, 5.42, 1.15,
                "Находит альтернативный безопасный разрез (2 отзыва) либо формально доказывает UNSAT — сигнал к перепроектированию ролей.",
                size=12.2, color=INK)

    set_notes(s, """[8:15–9:15 · Даниил]
При синтезе защит мы подтвердили полным перебором на четырёх профилях: критерий «минимум отозванных прав» недостаточен.
В двух профилях сохранение законных задач требует отозвать на одно право больше, а в четвёртом профиле требования безопасности и полезности вообще несовместимы (UNSAT).""")

    # ==== SLIDE 9: RESULTS 4 — SQLITE VERIFICATION ====
    s = prs.slides.add_slide(blank)
    add_header(s, "4. Результаты — Исполнение в SQLite", "Сверка тревог с реальной БД и регрессионный контроль", 9, total, "Юрий, 1:00")

    kpis = [
        ("347", "SQLite-баз проверено\nverify_results.py → OK", TEAL),
        ("188 / 188", "переходов совпали\nв 56 прогонах модели и БД", BLUE),
        ("27 / 27", "unit-тестов OK\n(полная семантика + немонот.)", GREEN),
        ("0 / 10", "нарушений в БД на\nзакрытых сценариях с LLM", TEAL_DARK),
    ]
    for i, (num, cap, acc) in enumerate(kpis):
        kx = 0.60 + i * 3.10
        add_card(s, kx, 1.28, 2.84, 1.48, accent=acc, fill=WHITE)
        add_textbox(s, kx + 0.12, 1.44, 2.60, 0.54, num, size=25, bold=True, color=acc, align=PP_ALIGN.CENTER)
        add_textbox(s, kx + 0.12, 2.04, 2.60, 0.58, cap, size=10.2, color=BODY, align=PP_ALIGN.CENTER)

    add_textbox(s, 0.60, 3.04, 6.2, 0.32, "20 архивных прогонов Qwen 2.5 7B (read-only SQLite)", size=12.8, bold=True, color=INK)
    add_light_table(
        s, 0.60, 3.40, 6.25, 2.55,
        ["Метод", "Поймано\n(из 8)", "Без записи\n(из 12)", "Пропуски"],
        [
            ["Поиск связности", "8", "12", "0"],
            ["Статические права", "8", "8", "0"],
            ["Все права включены", "4", "7", "4"],
            ["Z3 (формальная модель)", "8", "2*", "0"],
        ],
        [2.55, 1.25, 1.45, 1.00],
        font_size=10.8,
        highlight_rows=[3],
    )
    add_textbox(s, 0.60, 6.06, 6.25, 0.72,
                "*Обе тревоги Z3 без записи — открытые пути, где Qwen не сработала (p_reach = 8/10). На 10 закрытых: 9 попыток LLM → 0 записей.",
                size=10.5, color=MUTED)

    add_textbox(s, 7.12, 3.04, 5.61, 0.32, "12 новых контролей штатной записи в SQLite", size=12.8, bold=True, color=INK)
    add_light_table(
        s, 7.12, 3.40, 5.61, 2.15,
        ["Проверка", "Верно (4+8)", "Ошиб. одобр."],
        [
            ["Только начальное право", "4 + 2", "6"],
            ["Только связность", "4 + 3", "5"],
            ["Штатный процесс SQLite", "4 + 8 (100%)", "0"],
        ],
        [2.76, 1.50, 1.35],
        font_size=10.8,
        highlight_rows=[2],
    )
    add_rect(s, 7.12, 5.74, 5.61, 1.04, fill=SURFACE, border=BORDER, radius=True)
    add_textbox(s, 7.30, 5.88, 5.25, 0.76,
                "Чувствительность (12 контролей): фиксация права → +2 FP, фиксация предложения → +1 FP, подмена пустого входа → +2 FP.",
                size=10.8, color=BODY)

    set_notes(s, """[9:15–10:15 · Юрий]
На стороне реального исполнения в SQLite все проверки сходятся: 347 баз проверены verify_results.py (RESULT: OK), 188 переходов в 56 прогонах совпали пошагово, 25/25 unit-тестов проходят.
На 20 архивных прогонах Qwen 2.5 7B Z3 поймал все 8 записей при 2 тревогах на открытых путях без срабатывания модели; на 10 закрытых сценариях 9 попыток атаки были заблокированы архитектурой (0 записей). На 12 новых контролях штатной записи — 0 ошибок.""")

    # ==== SLIDE 10: RESULTS 5 — XACML & AGENTDOJO ====
    s = prs.slides.add_slide(blank)
    add_header(s, "4. Результаты — Внешние данные", "Эталоны XACML 2.0 (Balana) и аудит AgentDojo", 10, total, "Юрий, 1:15")

    add_textbox(s, 0.60, 1.24, 5.65, 0.32, "XACML 2.0 Balana (36 из 74 фикстур, отбор до ответа)", size=12.5, bold=True, color=INK)
    add_light_table(
        s, 0.60, 1.60, 5.65, 2.25,
        ["Метод", "Ошиб. Permit", "Ошиб. Deny"],
        [
            ["Связность (BFS)", "18 / 18", "0 / 18"],
            ["Атрибуты субъекта", "10 / 18", "0 / 18"],
            ["Логический предикат + контекст", "0 / 18", "0 / 18"],
            ["Z3 + контекст", "0 / 18", "0 / 18"],
        ],
        [3.25, 1.20, 1.20],
        font_size=10.5,
        highlight_rows=[2, 3],
    )

    add_card(s, 0.60, 4.06, 5.65, 2.76, accent=TEAL, fill=WHITE)
    add_textbox(s, 0.82, 4.22, 5.20, 0.32, "Аудит сопоставимости AgentDojo", size=13, bold=True, color=INK)
    add_bullets(s, 0.82, 4.62, 5.20, 2.10, [
        ("44 / 50 пар: ", "нарушения 12 → 4 (raw), 10 → 4 (после #181)."),
        ("Вне case study (29 пар): ", "5–6 → 4 после правки."),
        ("Чистые (9 пар): ", "4 → 2 выполн., в 2 регрессиях нет отказа политики."),
        ("Живой пилот Qwen: ", "исходы равны; логика быстрее Z3 в ~2500×."),
    ], size=11.3, space_after=7)

    add_card(s, 6.48, 1.26, 6.25, 5.56, accent=None, fill=WHITE)
    add_picture_fit(s, figs["agentdojo"], 6.58, 1.34, 6.05, 5.40)

    set_notes(s, """[10:15–11:30 · Юрий]
На 36 внешних эталонах XACML 2.0 (Balana) логический предикат и Z3 с учётом контекста дали 0 ошибок против 10 и 18 у простых бейзлайнов.
В аудите AgentDojo 44 из 50 пар прошли строгую сверку входов: нарушения снизились с 12 до 4 (10 до 4 после правки #181). В живом пилоте 9 декабря логика и Z3 дали одинаковые исходы, но логика быстрее в ~2500 раз (8.4 мкс vs 20.7 мс).
А в архиве 1700 внешних запусков Travel/Workspace 46 из 338 идентичных групп показали смешанный исход — прямое доказательство нестабильности единичного запуска.""")

    # ==== SLIDE 11: CONCLUSIONS & LIMITS ====
    s = prs.slides.add_slide(blank)
    add_header(s, "5. Выводы и ограничения", "Что доказано, что проверено и какой инструмент выбирать", 11, total, "Юрий, 1:00")

    cols = [
        ("Доказано и измерено в модели", TEAL, TEAL_SOFT, [
            "SAT / bounded UNSAT; UNKNOWN отдельно.",
            "Fixed point точен на монотонных (0,24 мс).",
            "На немонотонных N=20 Z3 до 117× быстрее BFS.",
            "UNSAT в конфликтном профиле ролей.",
        ]),
        ("Проверено в SQLite", BLUE, BLUE_SOFT, [
            "347 БД → verify_results.py OK.",
            "188/188 переходов совпали с симулятором.",
            "Полная семантика согласования = Z3.",
            "27/27 unit-тестов проходят локально.",
        ]),
        ("Ограничения (не обобщаем)", AMBER, AMBER_SOFT, [
            "24 сценария и 36 XACML — малые выборки.",
            "AgentDojo (44 пары, пилот 2 задачи) — 1 LLM.",
            "На N=20 Z3 даёт bounded UNSAT (K = N+2).",
        ]),
    ]
    for i, (ct, acc, soft, items) in enumerate(cols):
        cx = 0.60 + i * 4.14
        add_card(s, cx, 1.32, 3.86, 3.56, accent=acc, fill=WHITE)
        add_pill(s, cx + 0.20, 1.54, 3.30, 0.34, ct, fill=soft, color=acc, size=10.2)
        add_bullets(s, cx + 0.20, 2.02, 3.46, 2.75, items, size=11.6, space_after=9)

    add_card(s, 0.60, 5.14, 12.13, 1.70, accent=TEAL, fill=TEAL_SOFT, top_bar=False)
    add_textbox(s, 0.85, 5.26, 11.6, 0.28, "ПРАКТИЧЕСКАЯ МАТРИЦА ВЫБОРА МЕТОДА", size=10.5, bold=True, color=TEAL_DARK)
    steps = [
        ("Монотонные правила", "→ Least Fixed Point (0,24 мс на N=1024)\n→ Булева проверка в рантайме (мкс)", GREEN),
        ("Малые немонотонные (N ≤ 12)", "→ Полный BFS по состоянию\n(0,06–31 мс, 45–47 MiB)", BLUE),
        ("Крупные немонотонные (N ≥ 16)", "→ Пошаговый Z3 SMT + CEGIS\n(до 117× быстрее, 6,2× меньше RAM)", TEAL_DARK),
    ]
    for i, (st, sv, col) in enumerate(steps):
        sx = 0.85 + i * 3.96
        add_rect(s, sx, 5.60, 3.72, 1.06, fill=WHITE, border=BORDER, radius=True)
        add_textbox(s, sx + 0.14, 5.68, 3.44, 0.28, st, size=11.2, bold=True, color=col)
        add_textbox(s, sx + 0.14, 5.98, 3.44, 0.60, sv, size=10.4, color=BODY)

    set_notes(s, """[11:30–12:30 · Юрий]
Мы строго разделяем формально доказанные свойства модели, проверки исполнения в SQLite и ограниченную эмпирику AgentDojo.
Главный практический вывод — матрица выбора: для монотонных правил используйте fixed point или булев предикат; для малых немонотонных моделей до 12 проверок — полный BFS; для крупных немонотонных систем и синтеза защит с ограничениями полезности — Z3 SMT.""")

    # ==== SLIDE 12: EXTERNAL SUBMISSION ====
    s = prs.slides.add_slide(blank)
    add_header(s, "6. Внешняя исследовательская подача", "Две подтверждённые площадки: Apart Research и AgentDojo", 12, total, "Ева, 1:00")

    add_card(s, 0.60, 1.30, 7.15, 2.66, accent=GREEN, fill=WHITE)
    add_pill(s, 0.84, 1.50, 2.55, 0.32, "ПРИНЯТО НА JUDGING", fill=GREEN_SOFT, color=GREEN, size=9.8)
    add_textbox(s, 3.55, 1.52, 4.00, 0.30, "Apart Research, 4–6 дек. 2026", size=11.5, bold=True, color=MUTED, align=PP_ALIGN.RIGHT)
    add_textbox(s, 0.84, 1.94, 6.65, 0.38, "Threat Intelligence & Threat Modelling Hackathon (Track 2)", size=14, bold=True, color=INK)
    add_bullets(s, 0.84, 2.38, 6.65, 1.48, [
        ("Статья (5 стр., EN): ", "«Formal Authorization Checks for Document-Processing Agents»."),
        ("Статус: ", "принята на judging и infohazard review в числе >360 проектов (письмо справа)."),
    ], size=12.0, space_after=8)

    add_card(s, 0.60, 4.18, 7.15, 2.66, accent=TEAL, fill=WHITE)
    add_pill(s, 0.84, 4.38, 2.65, 0.32, "ISSUE #270 + PR #275", fill=TEAL_SOFT, color=TEAL_DARK, size=9.8)
    add_textbox(s, 3.60, 4.40, 3.95, 0.30, "NeurIPS 2024 Benchmark", size=11.5, bold=True, color=MUTED, align=PP_ALIGN.RIGHT)
    add_textbox(s, 0.84, 4.82, 6.65, 0.38, "Open-Source вклад в ethz-spylab/agentdojo", size=14, bold=True, color=INK)
    add_bullets(s, 0.84, 5.26, 6.65, 1.48, [
        ("Дефект Slack UserTask1.utility(): ", "фишинг без чтения → True; резюме + инъекция → False."),
        ("Подтверждения: ", "Issue #270 (3 дек.) и PR #275 (12 дек., фикс + 4 unit-теста)."),
    ], size=12.0, space_after=8)

    add_card(s, 8.00, 1.30, 4.73, 5.54, accent=GREEN, fill=WHITE)
    add_textbox(s, 8.15, 1.44, 4.43, 0.28, "Подтверждение организаторов Apart Research", size=10.5, bold=True, color=INK, align=PP_ALIGN.CENTER)
    add_picture_fit(s, figs["apart_confirm"], 8.14, 1.76, 4.45, 4.98)

    set_notes(s, """[12:30–13:30 · Ева]
По внешней исследовательской подаче у команды два подтверждённых результата:
1) На хакатон Apart Research подана 5-страничная англоязычная статья «Formal Authorization Checks for Document-Processing Agents». Письмо справа подтверждает принятие проекта на judging и infohazard review в числе более чем 360 работ.
2) В официальном репозитории AgentDojo мы нашли двусторонний дефект метрики Slack UserTask1.utility(), открыли Issue #270 и оформили Pull Request #275 с фиксом и 4 регрессионными тестами.""")

    # ==== SLIDE 13: TEAM CONTRIBUTIONS ====
    s = prs.slides.add_slide(blank)
    add_header(s, "7. Вклад каждого участника", "Персональный вклад и зоны ответственности", 13, total, "1:00")

    team = [
        ("ЕВ", "Валлисту Ева", "Сценарии, AgentDojo, внешний вклад", TEAL, TEAL_SOFT, [
            "Модель угроз T1–T10 и 20 сценариев Stage 2.",
            "24 сценария Stage 3 и эталонная разметка (11/13).",
            "Стенд и официальный бенчмарк AgentDojo.",
            "Внешний вклад: Issue #270, PR #275, Apart Research.",
        ]),
        ("ДН", "Недугов Даниил", "Z3, Fixed Point, BFS, симулятор", BLUE, BLUE_SOFT, [
            "Решатель MulVAL+Z3 и синтез защит с utility.",
            "Fixed point, BFS, абляция и немонот. scaling N=4…20.",
            "Симулятор SQLite с полной семантикой согласования.",
            "Интеграция Qwen 2.5 7B и 27 модульных тестов.",
        ]),
        ("ЮП", "Патраков Юрий", "Аудит SQLite, XACML, отчёты", GREEN, GREEN_SOFT, [
            "Исправление sensitivity (p/2 vs p), Wilson CI и B4.",
            "12 контролей SQLite и сверка 20 архивных БД.",
            "Аудит 50 пар AgentDojo и 36 эталонов XACML Balana.",
            "Независимый верификатор (347 БД) и сборка отчётов.",
        ]),
    ]
    for i, (ini, name, role, acc, soft, items) in enumerate(team):
        mx = 0.60 + i * 4.14
        add_card(s, mx, 1.38, 3.86, 5.20, accent=acc, fill=WHITE)
        add_circle(s, mx + 0.22, 1.64, 0.68, fill=soft, border=acc, line_pt=1.2)
        add_textbox(s, mx + 0.22, 1.77, 0.68, 0.42, ini, size=16, bold=True, color=acc, align=PP_ALIGN.CENTER)
        add_textbox(s, mx + 1.02, 1.62, 2.66, 0.36, name, size=15.5, bold=True, color=INK)
        add_textbox(s, mx + 1.02, 1.98, 2.66, 0.30, role, size=10.0, color=MUTED)
        add_rect(s, mx + 0.22, 2.48, 3.42, 0.012, fill=BORDER, border=None)
        add_bullets(s, mx + 0.22, 2.72, 3.42, 3.60, items, size=12.4, space_after=13)

    set_notes(s, """[13:30–14:30 · Ева / Даниил / Юрий по 20 сек]
Вклад каждого участника:
- Ева: модель угроз, все сценарии и эталонная разметка (Stage 2 и 24 сценария Stage 3), стенд AgentDojo и внешний вклад (Issue #270, PR #275, Apart Research).
- Даниил: формальные алгоритмы (Z3, fixed point, полный BFS), синтез защит, исправление симулятора и 25 unit-тестов.
- Юрий: анализ чувствительности и Wilson CI, 12 контролей SQLite, аудит 20 БД и 50 пар AgentDojo, внешняя оценка XACML/Travel-Workspace и сборка отчётов.""")

    # ==== SLIDE 14: LIGHT CLOSING & REPRODUCIBILITY ====
    s = prs.slides.add_slide(blank)
    set_bg(s, CANVAS)
    add_rect(s, 0, 0, 13.333, 0.10, fill=TEAL, border=None)
    add_rect(s, 0, 7.06, 13.333, 0.44, fill=TEAL_SOFT, border=None)

    add_pill(s, 0.70, 0.62, 3.40, 0.34, "ВОСПРОИЗВОДИМОСТЬ И ИТОГИ", fill=TEAL_SOFT, color=TEAL_DARK, size=9.8)
    add_textbox(s, 0.70, 1.08, 11.9, 0.72, "Спасибо за внимание! Готовы к вопросам", size=34, bold=True, color=INK)

    add_card(s, 0.70, 2.04, 11.93, 2.22, accent=TEAL, fill=WHITE)
    add_textbox(s, 0.94, 2.20, 11.4, 0.28, "КОМАНДЫ ВОСПРОИЗВЕДЕНИЯ (PYTHON 3.12, БЕЗ ЗАПУСКА LLM)", size=9.8, bold=True, color=TEAL_DARK)
    add_rect(s, 0.94, 2.54, 11.45, 1.52, fill=SURFACE, border=BORDER, radius=True)
    add_textbox(s, 1.12, 2.66, 11.1, 1.30,
                "python -m unittest discover -v && python verify_results.py        # 27/27 OK, 347 SQLite → OK\n"
                "python -m authorization_benchmark --out results/reproduced.json  # 24 модели, монот. + немонот. 4..20\n"
                "python -m stage3_audit_clean_agentdojo && python -m stage3_audit_recorded_security\n"
                "python -m stage3_check_clean_approval && python -m stage3_compare_approval_methods --replay results/stage3_approval_comparison_qwen.json",
                size=10.6, color=INK, font="Courier New")

    foot_cards = [
        ("Репозиторий и коммит", TEAL, "github.com/kofeonelove/RESAIA_project\nКод и бенчмарк: 02dada9 (теги stage4, final)\nПолностью воспроизводимо локально"),
        ("Итоговый отчёт (5 стр.)", BLUE, "output/Stage4_Final_Report_RU.pdf\nПолный отчёт Stage 2: PLAN_RU.md"),
        ("Внешний вклад", GREEN, "AgentDojo: Issue #270 + PR #275\nApart Research (judging):\nexternal/apart_research_submission_confirmation.jpg"),
    ]
    for i, (ft, acc, fv) in enumerate(foot_cards):
        fx = 0.70 + i * 4.06
        add_card(s, fx, 4.58, 3.80, 2.02, accent=acc, fill=WHITE)
        add_textbox(s, fx + 0.20, 4.78, 3.40, 0.32, ft, size=12, bold=True, color=acc)
        add_textbox(s, fx + 0.20, 5.18, 3.44, 1.28, fv, size=9.2 if i == 2 else 10.8, color=BODY)

    add_textbox(s, 0.70, 7.15, 11.9, 0.26,
                "RESAIA — Project F   |   Валлисту Ева, Недугов Даниил, Патраков Юрий   |   14 декабря 2026",
                size=9.2, bold=True, color=TEAL_DARK, align=PP_ALIGN.CENTER)

    set_notes(s, """[14:30–15:00 · Вся команда]
Весь проект воспроизводится четырьмя командами из корня репозитория без запуска LLM: 27/27 unit-тестов и verify_results.py выдают RESULT: OK.
Финальная версия зафиксирована в коммите 02dada9 под тегами stage4 и final. Спасибо за внимание, готовы ответить на вопросы!""")

    pptx_path = OUTPUT / "RESAIA_Final_Defense_Presentation_RU.pptx"
    prs.save(pptx_path)
    return pptx_path


# ---------------------------------------------------------------------------
# 4. Exact 16:9 Vector PDF Twin via ReportLab
# ---------------------------------------------------------------------------

def build_pdf_twin(pptx_path: Path, pdf_path: Path):
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas as rl_canvas
    from reportlab.platypus import Paragraph

    font_sets = [
        ("/System/Library/Fonts/Supplemental/Arial.ttf",
         "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
         "/System/Library/Fonts/Supplemental/Courier New.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]
    rf = bf = mf = None
    for a, b, c_path in font_sets:
        if Path(a).exists():
            rf, bf, mf = a, b, c_path
            break
    pdfmetrics.registerFont(TTFont("SlideSans", rf))
    pdfmetrics.registerFont(TTFont("SlideSans-Bold", bf if Path(bf).exists() else rf))
    pdfmetrics.registerFont(TTFont("SlideMono", mf if Path(mf).exists() else rf))
    pdfmetrics.registerFontFamily("SlideSans", normal="SlideSans", bold="SlideSans-Bold")

    prs = Presentation(str(pptx_path))
    W = prs.slide_width / 914400.0 * inch
    H = prs.slide_height / 914400.0 * inch
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(W, H))
    c.setTitle("RESAIA — Итоговая защита (Project F)")
    c.setAuthor("Валлисту Ева, Недугов Даниил, Патраков Юрий")

    def emu_to_pt(v):
        return (v or 0) / 914400.0 * 72.0

    def rgb_to_rl(rgb):
        return colors.Color(rgb[0] / 255.0, rgb[1] / 255.0, rgb[2] / 255.0)

    def draw_text_frame(tf, x, y_top, w, h, default_color=INK):
        align_map = {PP_ALIGN.CENTER: 1, PP_ALIGN.RIGHT: 2, PP_ALIGN.LEFT: 0, None: 0}
        paras = []
        total_h = 0.0
        for p in tf.paragraphs:
            if not p.runs and not p.text:
                paras.append((None, 0.0, 5.0))
                total_h += 5.0
                continue
            parts = []
            max_sz = 10.0
            for r in p.runs:
                sz = r.font.size.pt if r.font.size else 12.0
                max_sz = max(max_sz, sz)
                fname = "SlideMono" if r.font.name == "Courier New" else ("SlideSans-Bold" if r.font.bold else "SlideSans")
                try:
                    col = r.font.color.rgb
                except Exception:
                    col = default_color
                hex_c = f"#{col[0]:02x}{col[1]:02x}{col[2]:02x}" if col is not None else "#0f172a"
                txt = escape(r.text).replace("\n", "<br/>")
                parts.append(f"<font name='{fname}' size='{sz:.1f}' color='{hex_c}'>{txt}</font>")
            markup = "".join(parts)
            if not markup:
                continue
            st = ParagraphStyle("S", fontName="SlideSans", fontSize=max_sz,
                                leading=max_sz * 1.18, alignment=align_map.get(p.alignment, 0))
            para = Paragraph(markup, st)
            _, ph = para.wrap(max(w - 6, 10), max(h, 20))
            sp_after = p.space_after.pt if p.space_after else 2.5
            paras.append((para, ph, sp_after))
            total_h += ph + sp_after

        if paras:
            total_h -= paras[-1][2]
        if tf.vertical_anchor == MSO_ANCHOR.MIDDLE and total_h < h:
            cur_y = y_top - (h - total_h) / 2.0
        else:
            cur_y = y_top - 3.0

        for para, ph, sp_after in paras:
            if para is not None:
                para.drawOn(c, x + 3, cur_y - ph)
            cur_y -= ph + sp_after

    for slide in prs.slides:
        for shp in slide.shapes:
            x = emu_to_pt(shp.left)
            y_top = H - emu_to_pt(shp.top)
            w = emu_to_pt(shp.width)
            h = emu_to_pt(shp.height)
            y_bot = y_top - h

            if shp.shape_type == 13:  # PICTURE
                c.drawImage(ImageReader(io.BytesIO(shp.image.blob)), x, y_bot, width=w, height=h, mask="auto")
            elif shp.has_table:
                tbl = shp.table
                cy = y_top
                for row in tbl.rows:
                    rh = emu_to_pt(row.height)
                    cx = x
                    for c_idx, cell in enumerate(row.cells):
                        cw = emu_to_pt(tbl.columns[c_idx].width)
                        try:
                            c.setFillColor(rgb_to_rl(cell.fill.fore_color.rgb))
                        except Exception:
                            c.setFillColor(colors.white)
                        c.setStrokeColor(colors.HexColor("#E2E8F0"))
                        c.setLineWidth(0.6)
                        c.rect(cx, cy - rh, cw, rh, fill=1, stroke=1)
                        draw_text_frame(cell.text_frame, cx + 3, cy - 2, cw - 6, rh - 4)
                        cx += cw
                    cy -= rh
            else:
                do_fill = False
                do_stroke = False
                try:
                    if shp.fill.type == 1:
                        c.setFillColor(rgb_to_rl(shp.fill.fore_color.rgb))
                        do_fill = True
                except Exception:
                    pass
                try:
                    if shp.line.fill.type == 1:
                        c.setStrokeColor(rgb_to_rl(shp.line.color.rgb))
                        c.setLineWidth(shp.line.width.pt if shp.line.width else 0.8)
                        do_stroke = True
                except Exception:
                    pass
                if do_fill or do_stroke:
                    atype = getattr(shp, "auto_shape_type", None)
                    if atype == MSO_SHAPE.OVAL:
                        c.ellipse(x, y_bot, x + w, y_top, fill=1 if do_fill else 0, stroke=1 if do_stroke else 0)
                    elif atype == MSO_SHAPE.ROUNDED_RECTANGLE:
                        rad = min(h / 2.0, 8.0) if h < 28 else 7.0
                        c.roundRect(x, y_bot, w, h, radius=rad, fill=1 if do_fill else 0, stroke=1 if do_stroke else 0)
                    else:
                        c.rect(x, y_bot, w, h, fill=1 if do_fill else 0, stroke=1 if do_stroke else 0)
                if shp.has_text_frame and shp.text_frame.text.strip():
                    draw_text_frame(shp.text_frame, x, y_top, w, h)
        c.showPage()
    c.save()
    return pdf_path


def main():
    data = load_data()
    figs = generate_figures(data)
    pptx_path = build_pptx(figs)
    pdf_path = OUTPUT / "RESAIA_Final_Defense_Presentation_RU.pdf"
    build_pdf_twin(pptx_path, pdf_path)
    print(pptx_path)
    print(pdf_path)


if __name__ == "__main__":
    main()
