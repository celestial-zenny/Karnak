"""Entry point for the double-click app (the PyInstaller build in packaging/).

Double-clicked, there are no arguments: it opens `karnak ui` in the browser, starting at
the user's home folder, and stops by itself once the page has been closed for a while,
because there may be no terminal to press Ctrl+C in. Given arguments, the same file is
the full command line (`Karnak.exe code . --html report.html`), which is also how CI
smoke-tests a build without a browser.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional, Sequence

# Long enough to read a report in another tab and come back; short enough that a
# forgotten app does not run all day. The page's heartbeat keeps it alive while open.
IDLE_TIMEOUT_SECONDS = 15 * 60


def _user_args(argv: Sequence[str]) -> List[str]:
    # macOS can pass a process serial number (-psn_0_12345) to apps opened from Finder.
    return [a for a in argv if not a.startswith("-psn_")]


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _user_args(sys.argv[1:] if argv is None else argv)
    if args:
        from .cli import main as cli_main

        return cli_main(args)

    from .ui import serve

    return serve(
        Path.home(),
        open_browser=True,
        stream=sys.stdout,
        idle_timeout=IDLE_TIMEOUT_SECONDS,
        how_to_stop=(
            "Use the Quit button in the page, or close this window. It also stops by "
            "itself 15 minutes after the page is closed."
        ),
    )


if __name__ == "__main__":
    raise SystemExit(main())
