"""Entry point of bin/piigate-admin (python -I: the script directory is not on sys.path, so add the library by hand).

Running as root, it first verifies that the code it is about to import is root's: the script, every file and directory
under the plugin's `lib/` and `bin/`, its `config.json` and every ancestor directory up to `/` must belong to
TRUSTED_UID, not be writable by group or others, and the tree must hold no symlink (ancestors may be symlinks if
root-owned: `/opt/piigate/current`). Otherwise a same-user agent could plant code in a user-owned copy and get it run
as root behind a harmless-looking password dialog. Standard library only — nothing from lib/ is imported before the check.
"""

import os
import stat
import sys
from pathlib import Path

TRUSTED_UID = 0  # tests patch it


def _bad(path: str, st: os.stat_result, is_ancestor_link_ok: bool = False) -> str | None:
    if stat.S_ISLNK(st.st_mode):
        return None if is_ancestor_link_ok and st.st_uid == TRUSTED_UID else f"{path}: a symlink"
    if st.st_uid != TRUSTED_UID:
        return f"{path}: not owned by root"
    if st.st_mode & 0o022:
        return f"{path}: writable by group or others"
    return None


def check_ancestors(path: str) -> str | None:
    """Every prefix of `path` (as given and resolved), up to `/`, belongs to root and is not group/other-writable."""
    for candidate in {os.path.abspath(path), os.path.realpath(path)}:
        parts = Path(candidate).parts
        for n in range(1, len(parts) + 1):
            prefix = str(Path(*parts[:n]))
            if reason := _bad(prefix, os.lstat(prefix), is_ancestor_link_ok=True):
                return reason
    return None


def verify_tree(plugin_root: str, ancestors: bool = True) -> str | None:
    """None when the code tree under `plugin_root` is trustworthy, else the first problem found."""
    root = os.path.realpath(plugin_root)
    if ancestors and (reason := check_ancestors(plugin_root)):
        return reason
    paths = [root, os.path.join(root, "config.json")]
    def fail(e: OSError) -> None:
        raise e  # an unlistable subtree must not be skipped silently

    for sub in ("lib", "bin"):
        top = os.path.join(root, sub)
        paths.append(top)
        try:
            for dirpath, dirnames, filenames in os.walk(top, onerror=fail, followlinks=False):
                paths += [os.path.join(dirpath, n) for n in (*dirnames, *filenames)]
        except OSError as e:
            return f"{e.filename or top}: {e.strerror}"
    for path in paths:
        try:
            st = os.lstat(path)
        except OSError as e:
            return f"{path}: {e.strerror}"
        if reason := _bad(path, st):
            return reason
    return None


def main() -> int:
    here = Path(os.path.abspath(__file__)).parent  # not resolved: a symlinked script must be seen and refused
    plugin_root = str(here.parent)
    if os.geteuid() == 0 and (problem := verify_tree(plugin_root)):
        print(f"piigate-admin: refusing to run — the code tree is not trusted ({problem})", file=sys.stderr)
        return 1
    sys.path.insert(0, str(here))
    from piigate import admin

    return admin.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
