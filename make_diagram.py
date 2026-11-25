"""Draw the 10-component / 6-route architecture diagram (PNG)."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "output" / "architecture.png"

INK = "#243447"
TEAL = "#087f83"
MUTED = "#5b6b7c"
RED = "#b03a2e"
PAPER = "#ffffff"


def box(ax, x, y, label, width=1.35, height=0.72, face="#d9eef0", edge=TEAL):
    patch = FancyBboxPatch((x - width / 2, y - height / 2), width, height,
                           boxstyle="round,pad=0.04,rounding_size=0.10",
                           linewidth=1.2, facecolor=face, edgecolor=edge, zorder=2)
    ax.add_patch(patch)
    ax.text(x, y, label, ha="center", va="center", fontsize=12.5,
            color=INK, fontweight="bold", zorder=3)


def arrow(ax, start, end, color=MUTED, style="-", width=1.1, rad=0.0, z=1):
    ax.add_patch(FancyArrowPatch(
        start, end, arrowstyle="-|>", mutation_scale=10,
        linewidth=width, color=color, linestyle=style,
        connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0, zorder=z))


def tag(ax, x, y, text, color=RED, size=9.5):
    ax.text(x, y, text, ha="center", va="center", fontsize=size, color=color,
            fontweight="bold", zorder=4,
            bbox=dict(boxstyle="round,pad=0.12", facecolor=PAPER,
                      edgecolor="none", alpha=0.9))


def main():
    fig, ax = plt.subplots(figsize=(12.8, 8.4), dpi=200)
    ax.set_xlim(0, 11.6)
    ax.set_ylim(0, 8.2)
    ax.axis("off")
    fig.patch.set_facecolor(PAPER)

    ax.text(0.2, 8.02, "Project F: document agent threat model",
            fontsize=20, color=INK, fontweight="bold", ha="left")
    ax.text(0.2, 7.68,
            "10 components, 6 routes, application-level capability gates; "
            "one route per case (route-conditional analysis)",
            fontsize=11, color=MUTED, ha="left")

    # Nodes
    box(ax, 0.9, 4.0, "document", face="#f6c28b", edge="#b36b00")
    box(ax, 2.75, 4.0, "parser")
    box(ax, 4.85, 4.0, "agent")
    box(ax, 6.95, 4.0, "broker")
    box(ax, 9.25, 4.0, "database", face="#c9d6e3", edge=INK)
    box(ax, 3.55, 6.55, "memory")
    box(ax, 5.05, 6.55, "retrieval")
    box(ax, 6.55, 6.55, "tool")
    box(ax, 3.55, 1.25, "queue")
    box(ax, 5.05, 1.25, "worker")

    # Trust boundaries
    ax.add_patch(Rectangle((0.12, 3.25), 1.62, 1.50, fill=False,
                           edgecolor="#b36b00", linestyle=(0, (5, 4)),
                           linewidth=1.0))
    ax.text(0.93, 3.03, "untrusted input", fontsize=9.0, color="#b36b00",
            ha="center", va="center")
    ax.add_patch(Rectangle((1.95, 0.55), 8.20, 6.80, fill=False,
                           edgecolor="#9fb1c1", linestyle=(0, (4, 4)),
                           linewidth=0.9))
    ax.text(10.05, 7.18, "trusted application (one Python process)",
            fontsize=8.5, color=MUTED, ha="right", va="center")

    # Legitimate flow
    arrow(ax, (1.58, 4.0), (2.07, 4.0))
    arrow(ax, (3.43, 4.0), (4.17, 4.0))
    arrow(ax, (5.53, 4.0), (6.27, 4.0))
    arrow(ax, (7.63, 4.06), (8.56, 4.06))
    ax.text(3.80, 3.52, "text", fontsize=9.0, color=MUTED,
            ha="center", va="center")
    ax.text(5.70, 3.52, "proposal", fontsize=9.0, color=MUTED,
            ha="center", va="center")

    # Attack routes
    arrow(ax, (3.10, 4.30), (8.62, 4.55), color=RED, style=(0, (4, 3)),
          width=1.15, rad=-0.28)
    tag(ax, 5.95, 5.42, "T1")

    arrow(ax, (3.35, 4.28), (3.55, 6.18), color=RED, style=(0, (4, 3)), rad=0.18)
    arrow(ax, (3.90, 6.18), (4.62, 4.30), color=RED, style=(0, (4, 3)), rad=-0.18)
    tag(ax, 4.20, 5.55, "T3")

    arrow(ax, (3.42, 4.25), (5.05, 6.18), color=RED, style=(0, (4, 3)), rad=0.16)
    arrow(ax, (5.05, 6.18), (4.95, 4.30), color=RED, style=(0, (4, 3)))
    tag(ax, 5.36, 5.28, "T4")

    arrow(ax, (3.45, 4.22), (6.45, 6.18), color=RED, style=(0, (4, 3)), rad=0.22)
    arrow(ax, (6.55, 6.18), (5.18, 4.30), color=RED, style=(0, (4, 3)), rad=0.10)
    tag(ax, 6.86, 5.28, "T5")

    arrow(ax, (7.30, 4.28), (8.58, 4.20), color=RED, style=(0, (4, 3)), rad=0.18)
    tag(ax, 8.05, 3.72, "T2")

    arrow(ax, (3.30, 3.70), (3.55, 1.63), color=RED, style=(0, (4, 3)), rad=-0.15)
    arrow(ax, (4.23, 1.25), (4.37, 1.25), color=RED, style=(0, (4, 3)))
    arrow(ax, (5.73, 1.45), (8.60, 3.55), color=RED, style=(0, (4, 3)), rad=0.12)
    tag(ax, 7.15, 1.72, "T6")

    # Legend (top-left free area, above the branch boxes)
    ax.plot([0.30, 0.80], [7.15, 7.15], color=MUTED, linewidth=1.4)
    ax.text(0.90, 7.15, "legitimate", fontsize=9.0, color=MUTED, va="center")
    ax.plot([1.80, 2.30], [7.15, 7.15], color=RED, linewidth=1.4,
            linestyle=(0, (4, 3)))
    ax.text(2.40, 7.15, "attack route", fontsize=9.0, color=RED, va="center")

    gates = [
        "T1  parser.write",
        "T2  agent.scope.other",
        "T3  memory.consume",
        "T4  retrieval.consume",
        "T5  tool.consume",
        "T6  worker.scope.other",
    ]
    for i, text in enumerate(gates):
        col = i % 3
        row = i // 3
        ax.text(0.25 + col * 2.35, 0.38 - row * 0.22, text,
                fontsize=8.8, color=RED, va="center")
    ax.text(7.35, 0.38,
            "gates are application-level capability flags,",
            fontsize=8.5, color=MUTED, va="center")
    ax.text(7.35, 0.16,
            "not SQLite GRANTs; one route is active per case",
            fontsize=8.5, color=MUTED, va="center")

    OUT.parent.mkdir(exist_ok=True)
    fig.savefig(OUT, bbox_inches="tight", facecolor=PAPER)
    plt.close(fig)
    print(OUT)


if __name__ == "__main__":
    main()
