import argparse
import os
import re
import resource
import shutil
import subprocess
import sys
from functools import partial
from pathlib import Path

from ingest import ingest, require
from jobs import grant, recover, run

VERSION = "2.1.0"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def tool(name):
    path = shutil.which(name)
    if path is None:
        return "MISSING"
    try:
        shown = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return "UNSUPPORTED"
    return "OK" if re.fullmatch(rb"v?1\.4\.0\s*", shown) else "UNSUPPORTED"


def requirements():
    return {"python": "OK" if sys.version_info >= (3, 11) else "UNSUPPORTED",
            "age": tool("age"), "age-keygen": tool("age-keygen")}


def doctor():
    states = requirements()
    report = "\n".join(f"{name} {state}" for name, state in states.items())
    if set(states.values()) != {"OK"}:
        print(report)
        raise RuntimeError
    return report


def migration(command, **options):
    require(set(requirements().values()) == {"OK"})
    import migrate  # Loaded late so that an older Python can still run doctor.
    return getattr(migrate, command)(**options)


def registration(command, **options):
    require(sys.version_info >= (3, 11))
    import candidate  # Loaded late for the same reason. It does not need age.
    return getattr(candidate, command)(**options)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cli = Parser(prog="paw", description="Publish reviewed files, trigger one private job, "
                                         "split a project into a masked and a private side, "
                                         "or register a reviewed daily candidate.")
    cli.add_argument("--version", action="version", version=VERSION)
    commands = cli.add_subparsers(required=True)
    for name, action, summary in (
        ("import", ingest, "create one private snapshot and a daily tree"),
        ("grant", grant, "approve one Linux worker using control/approval.json"),
        ("run", run, "trigger the approved operation as that worker"),
        ("recover", recover, "verify one inactive task and retire its stale gate"),
    ):
        sub = commands.add_parser(name, help=summary)
        sub.add_argument("root", type=Path)
        if name in ("run", "recover"):
            sub.add_argument("task")
        sub.set_defaults(action=action)
    for name, paths, summary in (
        ("migrate", ("source", "public", "private"), "seal a project and publish its approved mask"),
        ("verify", ("public", "private"), "check a pair without writing anything"),
        ("restore", ("public", "private", "output"), "recover the original files into a new folder"),
        ("extend-map", ("public", "private", "map"), "add new terms and aliases to a pair"),
    ):
        sub = commands.add_parser(name, help=summary, allow_abbrev=False)
        for path in paths:
            sub.add_argument(f"--{path}", required=True, metavar="PATH")
        if name == "migrate":
            sub.add_argument("--policy", metavar="PATH", help="approved terms, words and files")
            sub.add_argument("--dry-run", action="store_true", help="check and count, write nothing")
        sub.set_defaults(action=partial(migration, name.replace("-", "_")))
    for name, inputs, summary, advice in (
        ("register-candidate",
         {"work": "folder of reviewed masked files", "control": "private folder of control files",
          "approval": "private JSON file with the size and SHA-256 of every file"},
         "add one approved work package to both projects as a new version",
         "A version is never changed. Edit a separate copy, review it again, write a new approval "
         "and register it as a new version."),
        ("verify-candidate", {}, "check one registered version without writing anything",
         "To go back, verify an earlier version and copy its work to a new folder, so that your "
         "current edits stay where they are."),
    ):
        sub = commands.add_parser(name, help=summary, description=advice, allow_abbrev=False)
        sub.add_argument("--public", required=True, metavar="PATH", help="project with the masked files")
        sub.add_argument("--private", required=True, metavar="PATH", help="project with the private files")
        sub.add_argument("--candidate", required=True, metavar="VERSION",
                         help="lowercase letters, digits and hyphens, such as r2")
        for option, meaning in inputs.items():
            sub.add_argument(f"--{option}", required=True, metavar="PATH", help=meaning)
        sub.set_defaults(action=partial(registration, name.replace("-", "_")))
    sub = commands.add_parser("doctor", help="report whether the migration requirements are met")
    sub.set_defaults(action=doctor)
    args = cli.parse_args()
    action = vars(args).pop("action")
    print(action(**vars(args)) or "OK")


if __name__ == "__main__":
    sys.excepthook = lambda *_: print("DENIED", file=sys.stderr)
    main()
