"""Figures for the revised paper: Fig. 1 architecture (with CodeQL and policy v2),
Fig. 2 recall on the development benchmark and both held-out applications."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(f"{HERE}/fig_rev", exist_ok=True)
plt.rcParams.update({"font.family": "serif", "font.serif": ["Liberation Serif", "DejaVu Serif"],
                     "font.size": 8, "axes.edgecolor": "#52514e", "axes.linewidth": 0.6})
INK, MUTED = "#0b0b0b", "#52514e"
C1, C2, C3, C4 = "#2a78d6", "#eb6834", "#1baf7a", "#6250d6"

# ---------------- Fig. 1 ----------------
fig, ax = plt.subplots(figsize=(4.4, 3.3), dpi=600)
ax.set_xlim(-7, 100); ax.set_ylim(0, 100); ax.axis("off")


def box(x, y, w, h, text, fc="#ffffff", ec=MUTED, bold=False, fs=6.4):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.5", fc=fc, ec=ec, lw=0.7))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=INK,
            fontweight="bold" if bold else "normal", linespacing=1.15)


def arrow(x1, y1, x2, y2, text=None):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", lw=0.7, color=MUTED, shrinkA=0, shrinkB=0, mutation_scale=7))
    if text:
        ax.text((x1 + x2) / 2 + (4 if x2 > x1 else -9), (y1 + y2) / 2 + 1.5, text, fontsize=6, color=MUTED, va="center")


box(1, 87, 40, 9.5, "Developer prompt +\nAI code assistant")
box(56, 87, 42, 9.5, "Generated API code\n(pull request)")
arrow(42, 91.5, 56, 91.5)
ax.add_patch(FancyBboxPatch((2, 25), 96, 52, boxstyle="round,pad=0.4,rounding_size=2", fc="#f0efec", ec=MUTED, lw=0.7))
ax.text(50, 73.5, "Pre-deployment security gate (CI stage)", ha="center", fontsize=7, fontweight="bold", color=INK)
arrow(77, 87, 77, 77.6)
xs = [4.5, 28, 51.5, 75]
labels = ["Bandit\n(AST plugins)", "Semgrep\n(community rules)", "CodeQL\n(data-flow queries)", "FinTech rules\nFT01–FT11 (v2)"]
for x, t in zip(xs, labels):
    box(x, 54, 20.5, 13, t, ec=C1 if "FinTech" in t else MUTED, fs=6.1)
    arrow(x + 10.25, 54, x + 10.25, 47.4)
box(5, 36, 90, 10.5, "CWE mapping → FinTech severity policy v2 → de-duplication", fs=6.2)
arrow(50, 36, 50, 31.6)
box(18, 26.6, 64, 4.6, "Gate decision + CWE + remediation hint", fs=6.1, bold=True)
box(2, 5, 42, 11, "BLOCK: exit 1, findings\nreturned to developer")
box(56, 5, 42, 11, "PASS: exit 0, deploy\nto staging → production")
arrow(36, 26.4, 23, 16.4, "fail")
arrow(64, 26.4, 77, 16.4, "pass")
ax.annotate("", xy=(-1, 91.5), xytext=(-1, 10.5),
            arrowprops=dict(arrowstyle="-|>", lw=0.7, color=C2, ls="--", shrinkA=0, shrinkB=0, mutation_scale=7))
ax.plot([-1, 2], [10.5, 10.5], color=C2, lw=0.7, ls="--")
ax.text(-3.6, 50, "regeneration loop (future work)", rotation=90, fontsize=5.8, color=C2, va="center", ha="center")
fig.savefig(f"{HERE}/fig_rev/fig1_architecture.png", bbox_inches="tight", pad_inches=0.02)
plt.close(fig)

# ---------------- Fig. 2 ----------------
r = json.load(open(f"{HERE}/results_rev.json", encoding="utf-8"))
cfgs = [("Bandit", "Bandit"), ("Semgrep", "Semgrep"), ("CodeQL", "CodeQL"), ("FT rules v2", "FT rules v2"),
        ("Gate v1 (accepted paper)", "Gate v1"), ("Gate v2 (revised)", "Gate v2")]
series = [
    ("FinVulnBench – generic classes (n=10, development)", [r["bench"][k]["recall_generic"] * 100 for k, _ in cfgs], C1, None),
    ("FinVulnBench – FinTech logic classes (n=10, development)", [r["bench"][k]["recall_fintech"] * 100 for k, _ in cfgs], C2, "////"),
    ("VAmPI held-out (n=8)", [r["vampi"][k]["recall"] * 100 for k, _ in cfgs], C3, "...."),
    ("crAPI workshop held-out (n=7)", [r["crapi"][k]["recall"] * 100 for k, _ in cfgs], C4, "xxxx"),
]
labels = [l for _, l in cfgs][::-1]
fig, ax = plt.subplots(figsize=(4.6, 3.6), dpi=600)
h = 0.2
for i, (name, vals, c, hatch) in enumerate(series):
    vals = vals[::-1]
    pos = [y + (1.5 - i) * h for y in range(len(labels))]
    ax.barh(pos, vals, height=h - 0.02, color=c, edgecolor="#fcfcfb", lw=0.5, hatch=hatch, label=name)
    for p, v in zip(pos, vals):
        ax.text(v + 1.2, p, (f"{v:.0f}" if abs(v - round(v)) < 1e-9 else f"{v:.1f}"), va="center", fontsize=5.6, color=INK)
ax.set_yticks(range(len(labels))); ax.set_yticklabels(labels, fontsize=7)
ax.set_xlim(0, 110); ax.set_xticks([0, 25, 50, 75, 100]); ax.set_xlabel("Recall (%)", fontsize=7)
ax.tick_params(axis="x", labelsize=6.5, colors=MUTED, length=2); ax.tick_params(axis="y", length=0)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.xaxis.grid(True, color="#e2e1dc", lw=0.5); ax.set_axisbelow(True)
ax.legend(loc="upper center", bbox_to_anchor=(0.4, -0.13), fontsize=6, frameon=False, ncol=1, handlelength=1.8)
fig.savefig(f"{HERE}/fig_rev/fig2_recall.png", bbox_inches="tight", pad_inches=0.02)
print("ok")
# Workflow check
