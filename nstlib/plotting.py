"""IEEE-style matplotlib defaults and figure saving helper."""
import os
import shutil

import matplotlib
# Pick Agg before importing pyplot so headless runs over SSH or inside Docker never fail looking for a display.
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker
import scienceplots

from . import config

# single-column figure width in inches for IEEE two-column layout
COLUMN_WIDTH = 3.45

# Fall back to matplotlib mathtext when TeX Live (latex + dvipng) is not installed.
_has_tex = bool(shutil.which("latex") and shutil.which("dvipng"))
plt.style.use(["science", "ieee"] if _has_tex else ["science", "ieee", "no-latex"])
# pdf.fonttype=42 embeds TrueType fonts instead of Type 3 bitmaps for vector PDFs
plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.labelsize": 8, "legend.fontsize": 7,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.grid": True, "grid.alpha": 0.3,
                     "grid.linestyle": "--", "pdf.fonttype": 42, "savefig.bbox": "tight", "savefig.pad_inches": 0.02})


def save(fig, name):
    """Save a matplotlib figure under results/figures/ and close it to release memory.

    Args:
        fig: Matplotlib Figure instance to save.
        name: Output filename (for example 'fig_concentration.pdf').
    """
    os.makedirs(config.FIGURES, exist_ok=True)
    path = os.path.join(config.FIGURES, name)
    fig.savefig(path)
    plt.close(fig)
    print(f"    figure: {path}")
