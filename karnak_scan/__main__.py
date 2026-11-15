"""`python -m karnak_scan ...`, the same as the `karnak` command."""

import sys

from .cli import main

sys.exit(main())
