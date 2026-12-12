"""Entry point of the root installer (run by `install/system.sh` as `python3 -I -B`, from a release that was already
verified, or from the root-owned /opt/piigate/current for `uninstall`). The library is added by hand (-I: the script
directory is not on sys.path), and only the library next to this very script is ever imported.

    system_main.py [--source <unpacked release>] install|update <version> <sha256> [<rootwhy-version>]
    system_main.py uninstall
"""

import os
import sys
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(HERE))
    from piigate import system

    source = None
    if argv[:1] == ["--source"] and len(argv) >= 2:
        source = Path(argv[1])
        if os.path.realpath(source) != os.path.realpath(HERE.parent):
            print("piigate system: --source must be the release this script belongs to", file=sys.stderr)
            return 2
        argv = argv[2:]
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    if command == "uninstall" and not args and source is None:
        return system.uninstall()
    if command in ("install", "update") and 2 <= len(args) <= 3:
        fn = system.install if command == "install" else system.update
        return fn(args[0], args[1], args[2] if len(args) > 2 else "", source=source)
    print("usage: system_main.py [--source DIR] install|update <version> <sha256> [<rootwhy-version>] | uninstall", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
