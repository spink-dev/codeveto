"""Allow running CodeVeto with ``python -m codeveto``."""

import sys

from codeveto.cli import main

if __name__ == "__main__":
    sys.exit(main())
