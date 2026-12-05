from typing import Any, Dict, List

from .model import Finding, JsonProblem, loads
from .rules import GRPC_BINDING, HTTP_BINDINGS, TYPICAL_TYP, decode_base64url, is_base64url, is_host_port, is_https_url

NOTE = "note: structure only; signatures are NOT verified and nothing here says an agent is safe or trustworthy"


def text_field(obj: Dict[str, Any], key: str, path: str) -> List[Finding]:
    if key not in obj:
        return [(path + "." + key, "missing-field", "error", "the field %s is missing" % key)]
    value = obj[key]
    if not isinstance(value, str) or value == "":
        return [(path + "." + key, "wrong-type", "error", "%s must be a non-empty string" % key)]
    return []


def list_field(obj: Dict[str, Any], key: str, path: str, non_empty: bool) -> List[Finding]:
    if key not in obj:
        return [(path + "." + key, "missing-field", "error", "the field %s is missing" % key)]
    value = obj[key]
    if not isinstance(value, list) or (non_empty and not value):
        return [(path + "." + key, "wrong-type", "error", "%s must be %s array" % (key, "a non-empty" if non_empty else "an"))]
    return []


def card_fields(card: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for key in ("name", "description", "version"):
        out.extend(text_field(card, key, "$"))
    out.extend(list_field(card, "supportedInterfaces", "$", True))
    if "capabilities" not in card:
        out.append(("$.capabilities", "missing-field", "error", "the field capabilities is missing"))
    elif not isinstance(card["capabilities"], dict):
        out.append(("$.capabilities", "wrong-type", "error", "capabilities must be an object"))
    for key in ("defaultInputModes", "defaultOutputModes", "skills"):
        out.extend(list_field(card, key, "$", True))
    return out


def interface_findings(card: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    items = card.get("supportedInterfaces")
    for i, item in enumerate(items if isinstance(items, list) else []):
        path = "$.supportedInterfaces[%d]" % i
        if not isinstance(item, dict):
            out.append((path, "wrong-type", "error", "an interface must be an object"))
            continue
        for key in ("url", "protocolBinding", "protocolVersion"):
            out.extend(text_field(item, key, path))
        url, binding = item.get("url"), item.get("protocolBinding")
        if not isinstance(url, str) or not isinstance(binding, str) or url == "" or binding == "":
            continue
        if binding in HTTP_BINDINGS:
            if not is_https_url(url):
                out.append((path + ".url", "non-https-interface", "error", "a %s url must be an absolute https:// URL" % binding))
        elif binding == GRPC_BINDING:
            if not is_host_port(url):
                out.append((path + ".url", "bad-grpc-address", "error", "a GRPC url must look like host:port"))
        else:
            out.append((path + ".protocolBinding", "unknown-binding", "info", "the protocolBinding is not JSONRPC, HTTP+JSON or GRPC; the field is an open string"))
    return out


def skill_findings(card: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    items = card.get("skills")
    seen: Dict[str, int] = {}
    for i, item in enumerate(items if isinstance(items, list) else []):
        path = "$.skills[%d]" % i
        if not isinstance(item, dict):
            out.append((path, "wrong-type", "error", "a skill must be an object"))
            continue
        for key in ("id", "name", "description"):
            out.extend(text_field(item, key, path))
        out.extend(list_field(item, "tags", path, False))
        sid = item.get("id")
        if isinstance(sid, str) and sid != "":
            if sid in seen:
                out.append((path + ".id", "duplicate-skill-id", "error", "this id repeats the skill at index %d" % seen[sid]))
            else:
                seen[sid] = i
    return out


def provider_findings(card: Dict[str, Any]) -> List[Finding]:
    if "provider" not in card:
        return []
    provider = card["provider"]
    if not isinstance(provider, dict):
        return [("$.provider", "wrong-type", "error", "provider must be an object")]
    return text_field(provider, "url", "$.provider") + text_field(provider, "organization", "$.provider")


def header_findings(protected: str, path: str) -> List[Finding]:
    raw = decode_base64url(protected)
    try:
        header = loads(raw.decode("utf-8")) if raw is not None else None
    except (JsonProblem, UnicodeDecodeError):
        header = None
    if not isinstance(header, dict):
        return [(path, "bad-protected-header", "error", "protected must decode to a JSON object")]
    out: List[Finding] = []
    for key in ("alg", "kid"):
        if not isinstance(header.get(key), str) or header[key] == "":
            out.append((path, "missing-header-field", "error", "the protected header needs a non-empty string %s" % key))
    if "typ" in header and header["typ"] != TYPICAL_TYP:
        out.append((path, "unusual-typ", "info", "the protected header typ is not JOSE"))
    if "jku" in header and not (isinstance(header["jku"], str) and is_https_url(header["jku"])):
        out.append((path, "non-https-jku", "error", "the protected header jku must be an absolute https:// URL"))
    return out


def signature_findings(card: Dict[str, Any]) -> List[Finding]:
    if "signatures" not in card:
        return []
    items = card["signatures"]
    if not isinstance(items, list):
        return [("$.signatures", "wrong-type", "error", "signatures must be an array")]
    out: List[Finding] = []
    for i, item in enumerate(items):
        path = "$.signatures[%d]" % i
        if not isinstance(item, dict):
            out.append((path, "wrong-type", "error", "a signature must be an object"))
            continue
        shape_ok = True
        for key in ("protected", "signature"):
            problems = text_field(item, key, path)
            out.extend(problems)
            if problems:
                shape_ok = False
            elif not is_base64url(item[key]):
                out.append((path + "." + key, "bad-base64url", "error", "%s must be base64url text with no + or /" % key))
                shape_ok = False
        if shape_ok:
            out.extend(header_findings(item["protected"], path + ".protected"))
    return out


def evaluate(card: Dict[str, Any]) -> List[Finding]:
    """Return (path, code, severity, text) findings in rule order."""
    out = card_fields(card) + interface_findings(card) + skill_findings(card) + provider_findings(card) + signature_findings(card)
    if "supportsAuthenticatedExtendedCard" in card:
        out.append(("$.supportsAuthenticatedExtendedCard", "renamed-field", "warn", "v1.0 uses capabilities.extendedAgentCard instead"))
    return out
