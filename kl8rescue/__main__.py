"""Entry point for ``python -m kl8rescue``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
