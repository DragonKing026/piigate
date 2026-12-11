"""Entry point of bin/piigate-admin (python -I: the script directory is not on sys.path, so add the library by hand)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from piigate import admin  # noqa: E402

if __name__ == "__main__":
    sys.exit(admin.main(sys.argv[1:]))
