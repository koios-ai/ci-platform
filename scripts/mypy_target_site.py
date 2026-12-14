#!/usr/local/bin/python3 -IS
"""Report the fixed PEP 561 directory to the pinned mypy search-path probe."""

import pathlib
import sys


def main() -> None:
    target_site = pathlib.Path("/workspace/target-site")
    if (
        len(sys.argv) != 3
        or pathlib.Path(sys.argv[1]).name != "pyinfo.py"
        or sys.argv[2] != "getsearchdirs"
        or not sys.flags.isolated
        or not sys.flags.no_site
        or not target_site.is_dir()
    ):
        raise SystemExit("unsupported mypy search-path query")
    # mypy expects (sys.path entries, site directories). Never run the supplied
    # script, start a target interpreter or put target packages on our sys.path.
    print(repr(([], [str(target_site)])))


if __name__ == "__main__":
    main()
