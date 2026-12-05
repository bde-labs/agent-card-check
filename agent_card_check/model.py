import json
from decimal import Decimal, DecimalException
from typing import Any, Dict, List, Optional, Tuple

MAX_BYTES = 1000000
Finding = Tuple[str, str, str, str]


class InputError(Exception):
    pass


class JsonProblem(Exception):
    pass


def no_constant(name: str) -> Any:
    raise JsonProblem("the JSON constant %s is not allowed" % name)


def no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise JsonProblem("a key is repeated in one object")
        out[key] = value
    return out


def loads(text: str) -> Any:
    try:
        return json.loads(text, parse_float=Decimal, parse_int=Decimal, parse_constant=no_constant, object_pairs_hook=no_duplicates)
    except JsonProblem:
        raise
    except (ValueError, RecursionError, DecimalException):
        raise JsonProblem("the text is not valid JSON")


def parse_card(data: bytes) -> Tuple[Optional[Dict[str, Any]], List[Finding]]:
    """Return the card object, or None and one finding saying why the file is not a card."""
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, [("$", "invalid-json", "error", "the file is not UTF-8")]
    try:
        root = loads(text)
    except JsonProblem as exc:
        return None, [("$", "invalid-json", "error", str(exc))]
    if not isinstance(root, dict):
        return None, [("$", "not-object", "error", "the root must be a JSON object")]
    return root, []
