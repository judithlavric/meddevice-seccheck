# Render docs/img/prioritization-funnel.png (requires matplotlib). Values from results/orthanc-26.12.0.prioritized.md.
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

stages = [
    ("Scanner matches", 565, "Grype, package × vulnerability", "#84b9f3"),
    ("Distinct findings", 200, "merged per source package", "#338ced"),
    ("Patient-risk P1 + P2", 17, "13 P1 · 4 P2 — act now / next release", "#1757ac"),
]
fig, ax = plt.subplots(figsize=(9, 3.3), dpi=200)
fig.patch.set_facecolor("#ffffff"); ax.set_facecolor("#ffffff")
h = 0.56
for i, (name, v, sub, col) in enumerate(stages):
    y = len(stages) - 1 - i
    ax.add_patch(FancyBboxPatch((0, y - h/2), v, h, boxstyle="round,pad=0,rounding_size=4",
                                mutation_aspect=0.01, linewidth=0, facecolor=col))
    ax.text(-12, y + 0.08, name, ha="right", va="center", fontsize=11.5, color="#191919", fontweight="bold")
    ax.text(-12, y - 0.2, sub, ha="right", va="center", fontsize=8.5, color="#666666")
    ax.text(v + 8, y, f"{v}", ha="left", va="center", fontsize=13, color="#191919", fontweight="bold")
ax.set_xlim(-10, 640); ax.set_ylim(-0.6, len(stages) - 0.4)
ax.axis("off")
ax.set_title("From 565 scanner matches to 17 patient-relevant priorities\nOrthanc 26.12.0 · Grype DB 2026-12-21",
             loc="left", fontsize=12.5, color="#191919", x=-0.42, pad=10)
plt.subplots_adjust(left=0.33, right=0.97, top=0.78, bottom=0.04)
fig.savefig("docs/img/prioritization-funnel.png", facecolor="#ffffff")
