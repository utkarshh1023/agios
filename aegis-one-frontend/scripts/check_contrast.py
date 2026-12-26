"""Checks every text colour on every surface, in both themes, against WCAG AA (4.5:1)."""
import re
import sys
from pathlib import Path

css = (Path(__file__).parent.parent / "src/styles/tokens.css").read_text()
TEXT = "ink soft muted accent violet good critical high medium low info".split()


def lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    a, b = sorted((lum(a), lum(b)), reverse=True)
    return (a + 0.05) / (b + 0.05)


bad = 0
for theme in ("dark", "light"):
    block = re.search(rf"data-theme='{theme}'\] \{{(.*?)\n\}}", css, re.S)[1]
    c = dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6})", block))
    pairs = [(t, s) for t in TEXT for s in ("ground", "panel", "raised")] + [("on-accent", "accent-fill")]
    rows = sorted((ratio(c[t], c[s]), t, s) for t, s in pairs)
    bad += sum(r < 4.5 for r, *_ in rows)
    print(f"{theme}: {len(rows)} pairs, lowest {rows[0][0]:.2f} ({rows[0][1]} on {rows[0][2]})", *[f"\n  FAIL {t} on {s} {r:.2f}" for r, t, s in rows if r < 4.5])
sys.exit(bool(bad))
