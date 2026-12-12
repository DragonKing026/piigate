"""Entry point of the root installer (run by `install/system.sh` as `python3 -I -B`, from a release that was already
verified, or from the root-owned /opt/piigate/current for `uninstall`). The library is added by hand (-I: the script
directory is not on sys.path), and only the library next to this very script is ever imported.

    system_main.py --source <unpacked release> [--documents <dir>] install <version> <sha256> [<rootwhy-version>]
    system_main.py --source <unpacked release> update <version> <sha256>
    system_main.py uninstall
"""

import os
import sys
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(HERE))
    from piigate import system

    source, documents = None, ""
    while argv[:1] in (["--source"], ["--documents"]) and len(argv) >= 2:
        if argv[0] == "--source":
            source = Path(argv[1])
        else:
            documents = argv[1]
        argv = argv[2:]
    if source is not None and os.path.realpath(source) != os.path.realpath(HERE.parent):
        print("piigate system: --source must be the release this script belongs to", file=sys.stderr)
        return 2
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    if command == "uninstall" and not args and source is None and not documents:
        return system.uninstall()
    if command in ("install", "update") and source is None:
        print("piigate system: install and update need --source <the unpacked, verified release> (use install/system.sh)", file=sys.stderr)
        return 2
    if command == "install" and 2 <= len(args) <= 3:
        return system.install(args[0], args[1], args[2] if len(args) > 2 else "", source=source, documents=documents)
    if command == "update" and len(args) == 2 and not documents:
        return system.update(args[0], args[1], source=source)
    print("usage: system_main.py --source DIR [--documents DIR] install <version> <sha256> [<rootwhy-version>] | update <version> <sha256> | uninstall", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
