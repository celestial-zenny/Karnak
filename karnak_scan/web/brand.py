"""Karnak's visual identity, "Temple at night": one source for every page that wears it.

Karnak is the temple complex at Luxor: a forest of sandstone columns, gold, and the
watchful eye that guarded thresholds. The palette is basalt and papyrus with a gold
accent and a lapis secondary; the mark is a geometric eye (after the wedjat, the Eye of
Horus, a sign of protection); the column rule is the hypostyle hall reduced to a divider.

Everything is inline CSS and SVG: no web fonts and no image requests, so pages render on
an air-gapped machine and no third party learns a page was opened. Type uses system
serif and sans stacks chosen for a classical, carved feel where available.
"""

from __future__ import annotations

import base64

# --- palette ---------------------------------------------------------------------------
# WCAG contrast on basalt / on card (#16140F), all at least AA (4.5:1) for body text:
# papyrus 15.3/14.6, papyrus-dim 8.6/8.2, papyrus-faint 5.4/5.2, gold 8.0/7.7,
# gold-bright 11.2/10.7, lapis-bright 7.0/6.7, carnelian 5.9/5.6; basalt on gold 8.0.
BASALT = "#0F0E0C"
GOLD = "#C9A24A"

TOKENS = """
:root {
  --basalt: #0F0E0C; --basalt-2: #16140F; --basalt-3: #1E1B15; --line: #383024; --line-soft: #2A251C;
  --papyrus: #EDE4D3; --papyrus-dim: #B7AC97; --papyrus-faint: #918773;
  --gold: #C9A24A; --gold-bright: #E2C275; --gold-deep: #8E7030; --gold-glow: rgba(201,162,74,.14);
  --lapis: #2E4A8B; --lapis-bright: #7D9BE0;
  --carnelian: #E06A57; --ochre: #E0954A; --sand: #D9C27A; --malachite: #5FB98A; --ash: #9A917F;
  --serif: "Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", "URW Palladio L", Georgia, serif;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --radius: 10px;
}
"""

# Shared building blocks: page frame, type, buttons, inputs, cards, the column rule.
BASE_CSS = TOKENS + """
* { box-sizing: border-box; }
html { color-scheme: dark; }
body { margin: 0; background: var(--basalt); color: var(--papyrus); font: 16px/1.6 var(--sans);
  -webkit-font-smoothing: antialiased; }
a { color: var(--gold-bright); text-decoration-color: rgba(226,194,117,.4); text-underline-offset: 3px; }
a:hover { color: var(--papyrus); }
h1, h2, h3 { font-family: var(--serif); font-weight: 600; letter-spacing: .005em; line-height: 1.2; margin: 0; }
code, pre, kbd { font-family: var(--mono); font-size: .9em; }
.wrap { max-width: 1080px; margin: 0 auto; padding: 0 20px; }
.nav { display: flex; align-items: center; justify-content: space-between; padding: 22px 0; gap: 16px; }
.brand { display: inline-flex; align-items: center; gap: 12px; color: var(--gold); text-decoration: none; }
.brand svg { width: 44px; height: 28px; }
.wordmark { font-family: var(--serif); font-size: 19px; letter-spacing: .32em; font-weight: 600; color: var(--gold); }
.nav-links { display: flex; gap: 22px; font-size: 15px; }
.nav-links a { color: var(--papyrus-dim); text-decoration: none; }
.nav-links a:hover { color: var(--gold-bright); }
.rule { height: 14px; margin: 28px 0; opacity: .55;
  background: repeating-linear-gradient(90deg, var(--gold-deep) 0 3px, transparent 3px 14px);
  -webkit-mask: linear-gradient(90deg, transparent, #000 15%, #000 85%, transparent);
          mask: linear-gradient(90deg, transparent, #000 15%, #000 85%, transparent); }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 12px 20px;
  border-radius: 8px; border: 1px solid var(--line); background: var(--basalt-3); color: var(--papyrus);
  font: 600 15px var(--sans); text-decoration: none; cursor: pointer; transition: border-color .15s, background .15s; }
.btn:hover { border-color: var(--gold-deep); color: var(--papyrus); }
.btn.gold { background: var(--gold); border-color: var(--gold); color: var(--basalt); }
.btn.gold:hover { background: var(--gold-bright); border-color: var(--gold-bright); }
.btn:disabled { opacity: .5; cursor: default; }
.btn:focus-visible, input:focus-visible { outline: 2px solid var(--gold-bright); outline-offset: 2px; }
input[type=text] { width: 100%; padding: 14px 16px; border-radius: 8px; border: 1px solid var(--line);
  background: var(--basalt-2); color: var(--papyrus); font: 16px var(--mono); }
input[type=text]::placeholder { color: var(--papyrus-faint); }
.card { background: var(--basalt-2); border: 1px solid var(--line-soft); border-radius: var(--radius); padding: 22px; }
.eyebrow { font: 600 12px var(--sans); letter-spacing: .18em; text-transform: uppercase; color: var(--gold); }
.muted { color: var(--papyrus-dim); }
.faint { color: var(--papyrus-faint); }
.notice { padding: 12px 16px; border-radius: 8px; background: rgba(224,106,87,.12); color: #F2A396;
  border: 1px solid rgba(224,106,87,.35); }
footer.site { border-top: 1px solid var(--line-soft); margin-top: 72px; padding: 28px 0 40px; color: var(--papyrus-faint);
  font-size: 14px; }
[hidden] { display: none !important; }
"""


def logo_svg(color: str = GOLD, *, title: str = "Karnak") -> str:
    """The mark: a geometric watchful eye, after the wedjat. Scales cleanly from 16px up."""
    return (
        f'<svg viewBox="0 0 64 40" role="img" aria-label="{title}" xmlns="http://www.w3.org/2000/svg">'
        f'<g fill="none" stroke="{color}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M8 6 Q32 -1 56 6"/>'  # brow
        '<path d="M5 20 Q32 2 59 20 Q32 34 5 20 Z"/>'  # eye
        '<path d="M27 28 L23 38"/>'  # the falling line beneath
        '<path d="M40 28 Q43 37 50 36 Q55 35 52 31"/>'  # the curl
        "</g>"
        f'<circle cx="32" cy="19" r="7" fill="{color}"/>'
        "</svg>"
    )


def favicon_data_uri() -> str:
    """The mark on basalt, as a data: URI favicon (no extra request)."""
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        f'<rect width="64" height="64" rx="14" fill="{BASALT}"/>'
        f'<g transform="translate(0 12)">{logo_svg().split(">", 1)[1].rsplit("</svg>", 1)[0]}</g>'
        "</svg>"
    )
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
