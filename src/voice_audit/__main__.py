"""Module entrypoint for `python -m voice_audit`."""

import sys

from voice_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
