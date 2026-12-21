#!/usr/bin/env python3
"""RedOps entry point.

Usage (on Termux):
  python3 redops.py            # main menu
  python3 redops.py --setup    # install attack engines from the repo
  python3 redops.py --diagnose # capability diagnostic report (shareable)
  python3 redops.py --assistant
  python3 redops.py --rescan
  python3 redops.py --version
"""

import sys

from redops.cli import main

if __name__ == "__main__":
    sys.exit(main())
