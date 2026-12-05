import sys
from typing import List

from .checks import NOTE, evaluate
from .model import MAX_BYTES, InputError, parse_card

USAGE = "error: expected CARD_JSON"


def read(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data: bytes = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read file")
    return data


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] == "" or argv[0].startswith("--"):
        sys.stderr.write(USAGE + chr(10))
        return 2
    path = argv[0]
    try:
        card, found = parse_card(read(path))
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (path, exc) + chr(10))
        return 2
    if card is not None:
        found = evaluate(card)
    lines = ["%s %s %s %s: %s" % (path, p, code, severity, text) for p, code, severity, text in found]
    count = {s: sum(1 for f in found if f[2] == s) for s in ("error", "warn", "info")}
    lines.append("findings: %d errors, %d warnings, %d info" % (count["error"], count["warn"], count["info"]))
    lines.append(NOTE)
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if count["error"] > 0 else 0


def main_cli() -> int:
    return main(sys.argv[1:])
