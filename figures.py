import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(f"{HERE}/fig", exist_ok=True)
plt.rcParams.update({"font.family": "serif", "font.serif": ["Liberation Serif", "DejaVu Serif"],
                     "font.size": 8, "axes.edgecolor": "#52514e", "axes.linewidth": 0.6})
INK, MUTED = "#0b0b0b", "#52514e"
C1, C2, C3 = "#2a78d6", "#eb6834", "#1baf7a"

# ---------------- Fig. 1: architecture ----------------
fig, ax = plt.subplots(figsize=(3.5, 3.05), dpi=300)
ax.set_xlim(-7, 100); ax.set_ylim(0, 100); ax.axis("off")


def box(x, y, w, h, text, fc="#ffffff", ec=MUTED, bold=False, fs=6.2):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.5",
                                fc=fc, ec=ec, lw=0.7))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=INK,
            fontweight="bold" if bold else "normal", linespacing=1.15)


def arrow(x1, y1, x2, y2, text=None, dashed=False):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", lw=0.7, color=MUTED, ls="--" if dashed else "-",
                                shrinkA=0, shrinkB=0, mutation_scale=7))
    if text:
        ax.text((x1 + x2) / 2 + 1.5, (y1 + y2) / 2, text, fontsize=6, color=MUTED, va="center")


box(1, 86, 40, 10, "Developer prompt +\nAI code assistant")
box(56, 86, 42, 10, "Generated API code\n(pull request / commit)")
arrow(42, 91, 56, 91)
# gate container
ax.add_patch(FancyBboxPatch((2, 26), 96, 50, boxstyle="round,pad=0.4,rounding_size=2",
                            fc="#f0efec", ec=MUTED, lw=0.7))
ax.text(50, 72.5, "Pre-deployment security gate (CI stage)", ha="center", fontsize=7, fontweight="bold", color=INK)
arrow(77, 86, 77, 76.6)
box(5, 54, 27, 13, "Bandit\n(generic SAST)", fc="#ffffff")
box(36.5, 54, 27, 13, "Semgrep\ncommunity rules", fc="#ffffff")
box(68, 54, 27, 13, "FinTech rules\nFT01–FT11", fc="#ffffff", ec=C1)
for x in (18.5, 50, 81.5):
    arrow(x, 54, x, 47.4)
box(5, 36, 90, 10.5, "CWE mapping → FinTech severity policy → de-dup", fs=6)
arrow(50, 36, 50, 32.4)
box(22, 27.5, 56, 4.6, "Gate decision + remediation hints", fs=6, bold=True)
# outputs
box(2, 5, 42, 11, "BLOCK: findings sent\nback to developer")
box(56, 5, 42, 11, "PASS: deploy to\nstaging → production")
arrow(36, 27.3, 23, 16.4, "fail")
arrow(64, 27.3, 77, 16.4, "pass")
ax.annotate("", xy=(-1, 91), xytext=(-1, 10.5),
            arrowprops=dict(arrowstyle="-|>", lw=0.7, color=C2, ls="--", shrinkA=0, shrinkB=0,
                            mutation_scale=7, connectionstyle="arc3,rad=0"))
ax.plot([-1, 2], [10.5, 10.5], color=C2, lw=0.7, ls="--"); ax.plot([-1, 1], [91, 91], color=C2, lw=0.0)
ax.text(-3.5, 50, "security-aware regeneration", rotation=90, fontsize=5.8, color=C2, va="center", ha="center")
fig.savefig(f"{HERE}/fig/fig1_architecture.png", bbox_inches="tight", pad_inches=0.02)
plt.close(fig)

# ---------------- Fig. 2: recall comparison ----------------
b = json.load(open(f"{HERE}/results_bench.json", encoding="utf-8"))["results"]
v = json.load(open(f"{HERE}/results_vampi.json", encoding="utf-8"))["results"]
cfgs = [("Bandit", "Bandit"), ("Semgrep (community rules)", "Semgrep"),
        ("Bandit + Semgrep (union)", "Bandit + Semgrep"), ("FinTech rules only", "FinTech rules only"),
        ("Proposed gate (full)", "Proposed gate")]
gen = [b[k]["generic"]["recall"] * 100 for k, _ in cfgs]
fin = [b[k]["fintech"]["recall"] * 100 for k, _ in cfgs]
hold = [v[k]["recall"] * 100 for k, _ in cfgs]
labels = [l for _, l in cfgs][::-1]
gen, fin, hold = gen[::-1], fin[::-1], hold[::-1]

fig, ax = plt.subplots(figsize=(3.5, 2.45), dpi=300)
h = 0.25
ys = range(len(labels))
series = [("FinVulnBench – generic weaknesses (n=10)", gen, C1, None),
          ("FinVulnBench – FinTech logic weaknesses (n=10)", fin, C2, "////"),
          ("VAmPI held-out (n=8)", hold, C3, "...")]
for i, (name, vals, c, hatch) in enumerate(series):
    pos = [y + (1 - i) * h for y in ys]
    bars = ax.barh(pos, vals, height=h - 0.03, color=c, edgecolor="#fcfcfb", lw=0.6, hatch=hatch, label=name)
    for p, val in zip(pos, vals):
        ax.text(val + 1.5, p, (f"{val:.0f}" if val == int(val) else f"{val:.1f}"), va="center", fontsize=6, color=INK)
ax.set_yticks(list(ys)); ax.set_yticklabels(labels, fontsize=7)
ax.set_xlim(0, 112); ax.set_xticks([0, 25, 50, 75, 100])
ax.set_xlabel("Recall (%)", fontsize=7)
ax.tick_params(axis="x", labelsize=6.5, colors=MUTED, length=2)
ax.tick_params(axis="y", length=0)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.xaxis.grid(True, color="#e2e1dc", lw=0.5); ax.set_axisbelow(True)
ax.legend(loc="upper center", bbox_to_anchor=(0.42, -0.2), fontsize=6, frameon=False, ncol=1, handlelength=1.6)
fig.savefig(f"{HERE}/fig/fig2_recall.png", bbox_inches="tight", pad_inches=0.02)
plt.close(fig)
print("ok")
