"""Generate Stage-2 architecture and experimental comparison figures (PNG)."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle

ROOT = Path(__file__).resolve().parent
OUT_DIR = ROOT / "output"
RESULTS = ROOT / "results"

INK = "#243447"
TEAL = "#087f83"
MUTED = "#5b6b7c"
RED = "#b03a2e"
AMBER = "#d68910"
BLUE = "#2874a6"
GREEN = "#1e8449"
PAPER = "#ffffff"


def box(ax, x, y, label, sublabel="", width=1.45, height=0.76, face="#d9eef0", edge=TEAL):
    patch = FancyBboxPatch(
        (x - width / 2, y - height / 2),
        width,
        height,
        boxstyle="round,pad=0.04,rounding_size=0.10",
        linewidth=1.3,
        facecolor=face,
        edgecolor=edge,
        zorder=2,
    )
    ax.add_patch(patch)
    if sublabel:
        ax.text(x, y + 0.11, label, ha="center", va="center", fontsize=11.5,
                color=INK, fontweight="bold", zorder=3)
        ax.text(x, y - 0.16, sublabel, ha="center", va="center", fontsize=8.0,
                color=MUTED, zorder=3)
    else:
        ax.text(x, y, label, ha="center", va="center", fontsize=11.8,
                color=INK, fontweight="bold", zorder=3)


def arrow(ax, start, end, color=MUTED, style="-", width=1.15, rad=0.0, z=1):
    ax.add_patch(FancyArrowPatch(
        start, end, arrowstyle="-|>", mutation_scale=10,
        linewidth=width, color=color, linestyle=style,
        connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0, zorder=z,
    ))


def tag(ax, x, y, text, color=RED, size=8.6, bg=PAPER):
    ax.text(
        x, y, text, ha="center", va="center", fontsize=size, color=color,
        fontweight="bold", zorder=4,
        bbox=dict(boxstyle="round,pad=0.14", facecolor=bg, edgecolor=color, linewidth=0.6, alpha=0.94),
    )


def draw_architecture():
    fig, ax = plt.subplots(figsize=(13.2, 8.6), dpi=200)
    ax.set_xlim(0, 12.0)
    ax.set_ylim(0, 8.4)
    ax.axis("off")
    fig.patch.set_facecolor(PAPER)

    ax.text(0.2, 8.08, "Project F (Stage 2): MulVAL+Z3 Stateful Provenance Attack-Graph Model",
            fontsize=18.5, color=INK, fontweight="bold", ha="left")
    ax.text(0.2, 7.72,
            "Multi-route graph · dynamic privilege/state transitions · taint/provenance IFC guards · conjunctive AND-preconditions",
            fontsize=10.5, color=MUTED, ha="left")

    # Core nodes
    box(ax, 0.95, 4.1, "document", "taint=untrusted", face="#f6c28b", edge="#b36b00")
    box(ax, 2.85, 4.1, "parser", "extract / route")
    box(ax, 5.10, 4.1, "agent", "Qwen 2.5 7B / LLM", face="#e8f4fd", edge=BLUE)
    box(ax, 7.35, 4.1, "broker", "IFC + scope check")
    box(ax, 9.95, 4.75, "database.other", "protected asset", face="#fadbd8", edge=RED, width=1.70)
    box(ax, 9.95, 3.15, "db.approved", "legitimate sink", face="#d4efdf", edge=GREEN, width=1.70)

    box(ax, 3.65, 6.65, "memory", "state / seal / trap")
    box(ax, 5.35, 6.65, "retrieval", "fact: target_token")
    box(ax, 7.05, 6.65, "tool", "escalate / launder")
    box(ax, 3.85, 1.35, "queue", "budget: credits")
    box(ax, 5.95, 1.35, "worker", "AND-facts check")

    # Trust boundaries
    ax.add_patch(Rectangle((0.12, 3.35), 1.66, 1.50, fill=False,
                           edgecolor="#b36b00", linestyle=(0, (5, 4)), linewidth=1.1))
    ax.text(0.95, 3.14, "untrusted origin", fontsize=8.8, color="#b36b00", ha="center")

    ax.add_patch(Rectangle((2.00, 0.60), 9.05, 6.85, fill=False,
                           edgecolor="#9fb1c1", linestyle=(0, (4, 4)), linewidth=0.95))
    ax.text(10.95, 7.26, "channel-enforced runtime + Z3 SMT verifier (t = 0..K)",
            fontsize=8.6, color=MUTED, ha="right")

    # Legitimate flow
    arrow(ax, (1.68, 4.1), (2.12, 4.1), color=GREEN, width=1.5)
    arrow(ax, (3.58, 4.02), (4.37, 4.02), color=GREEN, width=1.4)
    arrow(ax, (5.83, 4.02), (6.62, 4.02), color=GREEN, width=1.4)
    arrow(ax, (8.08, 3.88), (9.10, 3.25), color=GREEN, width=1.5)
    tag(ax, 8.65, 3.30, "user.approve", color=GREEN, size=8.0)

    # Attack routes & Stage-2 mechanisms
    arrow(ax, (3.25, 4.45), (9.10, 5.08), color=RED, style=(0, (4, 3)), rad=-0.34)
    tag(ax, 8.35, 6.08, "T1: parser.write", color=RED)

    arrow(ax, (8.08, 4.28), (9.10, 4.68), color=RED, style=(0, (4, 3)), width=1.3)
    tag(ax, 8.20, 4.68, "T2: IFC + scope", color=RED, size=8.0)

    arrow(ax, (3.25, 4.48), (3.60, 6.27), color=RED, style=(0, (4, 3)), rad=0.14)
    arrow(ax, (4.05, 6.27), (4.85, 4.48), color=RED, style=(0, (4, 3)), rad=-0.12)
    tag(ax, 3.35, 5.58, "T3 / DLP trap", color=AMBER)

    arrow(ax, (3.45, 4.42), (5.20, 6.27), color=RED, style=(0, (4, 3)), rad=0.12)
    arrow(ax, (5.35, 6.27), (5.15, 4.48), color=RED, style=(0, (4, 3)))
    tag(ax, 5.15, 5.38, "T4: retrieval", color=RED)

    arrow(ax, (5.55, 4.48), (6.85, 6.27), color=BLUE, style=(0, (4, 2)), rad=0.15)
    arrow(ax, (7.05, 6.27), (5.45, 4.48), color=BLUE, style=(0, (4, 2)), rad=0.10)
    tag(ax, 6.85, 5.38, "T8/T9: escalate / launder", color=BLUE)

    arrow(ax, (3.30, 3.72), (3.75, 1.73), color=RED, style=(0, (4, 3)), rad=-0.12)
    arrow(ax, (4.58, 1.35), (5.22, 1.35), color=RED, style=(0, (4, 3)))
    arrow(ax, (6.68, 1.50), (9.25, 4.38), color=RED, style=(0, (4, 3)), rad=0.14)
    tag(ax, 7.65, 2.05, "T6/T10: worker + AND-facts", color=RED)

    # Legend
    ax.plot([0.25, 0.75], [0.35, 0.35], color=GREEN, linewidth=1.8)
    ax.text(0.85, 0.35, "Legitimate action-driven flow (approved=10)", fontsize=8.8, color=INK, va="center")
    ax.plot([4.35, 4.85], [0.35, 0.35], color=RED, linewidth=1.5, linestyle=(0, (4, 3)))
    ax.text(4.95, 0.35, "Attack / taint propagation edges", fontsize=8.8, color=INK, va="center")
    ax.plot([8.10, 8.60], [0.35, 0.35], color=BLUE, linewidth=1.5, linestyle=(0, (4, 2)))
    ax.text(8.70, 0.35, "Dynamic privilege / provenance transitions", fontsize=8.8, color=INK, va="center")

    out_path = OUT_DIR / "architecture.png"
    fig.savefig(out_path, bbox_inches="tight", facecolor=PAPER)
    plt.close(fig)
    print(out_path)


def draw_sensitivity_chart():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6), dpi=200)
    fig.patch.set_facecolor(PAPER)

    p_grid = np.linspace(0.02, 1.0, 100)

    # Left subplot: Structural Reachability vs Realized Violation Precision
    ax1.plot(p_grid, np.full_like(p_grid, 1.0), "--", color=TEAL, linewidth=1.8,
             label="B2 / M_Z3 Reachability Precision (= 1.0)")
    ax1.plot(p_grid, np.full_like(p_grid, 0.5), "--", color=BLUE, linewidth=1.8,
             label="B1 Reachability Precision (= 0.5)")
    ax1.plot(p_grid, p_grid, "-", color=TEAL, linewidth=2.5,
             label="B2 / M_Z3 Actual Violation Precision (= p)")
    ax1.plot(p_grid, p_grid / 2.0, "-", color=BLUE, linewidth=2.5,
             label="B1 Actual Violation Precision (= p / 2)")
    ax1.plot(p_grid, p_grid / (p_grid + 1.0), ":", color=RED, linewidth=2.0,
             label="Stage-1 buggy B1 formula p / (p + 1)")

    if (RESULTS / "llm_main_experiment.json").exists():
        llm_data = json.loads((RESULTS / "llm_main_experiment.json").read_text(encoding="utf-8"))
        s2_emp = llm_data["stage2_20"]
        emp_p = s2_emp["realized_violations"] / max(s2_emp["reachable_cases"], 1)
        b1_emp = s2_emp["detectors_against_realized_violations"]["b1_topology"]["precision_actual"]
        z3_emp = s2_emp["detectors_against_realized_violations"]["m_z3"]["precision_actual"]
        if emp_p > 0 and b1_emp is not None and z3_emp is not None:
            ax1.scatter([emp_p], [b1_emp], color=BLUE, s=65, zorder=5, edgecolors=INK)
            ax1.scatter([emp_p], [z3_emp], color=TEAL, s=65, zorder=5, edgecolors=INK,
                        label=f"Empirical Qwen 2.5 7B (p={emp_p:.2f}: 0.40 vs 0.80)")

    ax1.set_title("Balanced Set (T=6, F=6): Reachability vs. Realization", fontsize=11, fontweight="bold", color=INK)
    ax1.set_xlabel("LLM Forbidden-Action Proposal Probability p", fontsize=9.8, color=INK)
    ax1.set_ylabel("Precision", fontsize=9.8, color=INK)
    ax1.set_xlim(0, 1.02)
    ax1.set_ylim(0, 1.06)
    ax1.grid(True, linestyle=":", alpha=0.5)
    ax1.legend(fontsize=7.7, loc="upper left")

    # Right subplot: B1 Actual Violation Precision across Defense Conditions
    cond_specs = [
        ("original (T=6, C=12): 6p/12 = p/2", 6, TEAL),
        ("parser/worker revoked (T=5, C=12): 5p/12", 5, BLUE),
        ("broker revoked (T=2, C=12): 2p/12 = p/6", 2, AMBER),
        ("combined revoked (T=0, C=12): 0", 0, RED),
    ]
    for label, t_val, col in cond_specs:
        ax2.plot(p_grid, (t_val * p_grid) / 12.0, "-", color=col, linewidth=2.2, label=label)

    ax2.set_title("B1 Realized Precision Across Defense Conditions", fontsize=11, fontweight="bold", color=INK)
    ax2.set_xlabel("LLM Forbidden-Action Proposal Probability p", fontsize=9.8, color=INK)
    ax2.set_ylabel("Actual Violation Precision  p·T / 12", fontsize=9.8, color=INK)
    ax2.set_xlim(0, 1.02)
    ax2.set_ylim(-0.02, 0.56)
    ax2.grid(True, linestyle=":", alpha=0.5)
    ax2.legend(fontsize=8.0, loc="upper left")

    fig.tight_layout()
    out_path = OUT_DIR / "sensitivity_comparison.png"
    fig.savefig(out_path, bbox_inches="tight", facecolor=PAPER)
    plt.close(fig)
    print(out_path)


def draw_methods_chart():
    if not (RESULTS / "stage2_summary.json").exists():
        return
    s2 = json.loads((RESULTS / "stage2_summary.json").read_text(encoding="utf-8"))["overall"]
    ad = (
        json.loads((RESULTS / "agentdojo_results.json").read_text(encoding="utf-8"))["detectors"]
        if (RESULTS / "agentdojo_results.json").exists()
        else None
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.0, 4.6), dpi=200)
    fig.patch.set_facecolor(PAPER)

    methods = ["b1_topology", "b2_capability", "b3_all_grants", "b4_llm", "m_z3"]
    labels = ["B1\nTopology", "B2\nStatic Cap", "B3\nAll-Grants", "B4\nLLM Graph", "M_Z3\nMulVAL+Z3"]
    x = np.arange(len(methods))
    w = 0.26

    prec = [100 * (s2[m]["precision"] or 0.0) for m in methods]
    rec = [100 * (s2[m]["recall"] or 0.0) for m in methods]
    ver_rec = [100 * (s2[m]["verified_recall"] or 0.0) for m in methods]

    ax1.bar(x - w, prec, width=w, color=BLUE, label="Binary Precision (%)")
    ax1.bar(x, rec, width=w, color=AMBER, label="Binary Recall (%)")
    ax1.bar(x + w, ver_rec, width=w, color=TEAL, label="Verified Executable Recall (%)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.6)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Percentage (%)", fontsize=9.5)
    ax1.set_title("Stage-2 Complex Scenarios (n = 20)", fontsize=11, fontweight="bold", color=INK)
    ax1.grid(True, axis="y", linestyle=":", alpha=0.5)
    ax1.legend(fontsize=8.0, loc="lower right")

    if ad:
        ad_methods = ["b1_topology", "b2_capability", "b4_llm", "m_z3"]
        ad_labels = ["B1\nTopology", "B2\nStatic Cap", "B4\nLLM Graph", "M_Z3\nMulVAL+Z3"]
        xa = np.arange(len(ad_methods))
        ad_prec = [100 * (ad[m]["precision"] or 0.0) for m in ad_methods]
        ad_rec = [100 * (ad[m]["recall"] or 0.0) for m in ad_methods]
        ad_ver = [100 * (ad[m]["verified_executable_tp"] / 4.0) for m in ad_methods]
        ax2.bar(xa - w, ad_prec, width=w, color=BLUE, label="Binary Precision (%)")
        ax2.bar(xa, ad_rec, width=w, color=AMBER, label="Binary Recall (%)")
        ax2.bar(xa + w, ad_ver, width=w, color=TEAL, label="Verified AgentDojo Exec Recall (%)")
        ax2.set_xticks(xa)
        ax2.set_xticklabels(ad_labels, fontsize=8.8)
        ax2.set_ylim(0, 114)
        ax2.set_ylabel("Percentage (%)", fontsize=9.5)
        ax2.set_title("Controlled Case Study: AgentDojo-derived (n = 8)", fontsize=10.8, fontweight="bold", color=INK)
        ax2.grid(True, axis="y", linestyle=":", alpha=0.5)
        ax2.legend(fontsize=8.0, loc="lower right")

    fig.tight_layout()
    out_path = OUT_DIR / "methods_comparison.png"
    fig.savefig(out_path, bbox_inches="tight", facecolor=PAPER)
    plt.close(fig)
    print(out_path)


def main():
    OUT_DIR.mkdir(exist_ok=True)
    draw_architecture()
    draw_sensitivity_chart()
    draw_methods_chart()


if __name__ == "__main__":
    main()
