import argparse
import os
import resource
import sys
from pathlib import Path

from ingest import ingest
from jobs import grant, recover, run


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cli = Parser(prog="paw", description="Publish reviewed files or trigger one private job.")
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
    args = cli.parse_args()
    action = vars(args).pop("action")
    action(**vars(args))
    print("OK")


if __name__ == "__main__":
    sys.excepthook = lambda *_: print("DENIED", file=sys.stderr)
    main()
