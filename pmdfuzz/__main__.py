"""Allow ``python -m pmdfuzz`` as well as ``python -m pmdfuzz.cli``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
