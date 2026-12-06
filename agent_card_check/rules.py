import base64
import binascii
import ipaddress
import string
from typing import Optional

B64URL = string.ascii_letters + string.digits + "-_"
HOST_CHARS = string.ascii_letters + string.digits + ".-"
UNRESERVED = string.ascii_letters + string.digits + "-._~"
SUB_DELIMS = "!$&'()*+,;="
REG_NAME_CHARS = UNRESERVED + SUB_DELIMS
IPV_FUTURE_CHARS = REG_NAME_CHARS + ":"
HTTP_BINDINGS = ("JSONRPC", "HTTP+JSON")
GRPC_BINDING = "GRPC"
TYPICAL_TYP = "JOSE"


def _is_valid_port(port: str) -> bool:
    if not (port != "" and port.isascii() and port.isdigit()):
        return False
    stripped = port.lstrip("0")
    return stripped != "" and len(stripped) <= 5 and 1 <= int(stripped) <= 65535


def _is_host(host: str) -> bool:
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        return inner != "" and all(c in string.hexdigits + ":." for c in inner)
    return host != "" and all(c in HOST_CHARS for c in host)


def _is_ip_literal(host: str) -> bool:
    if not (host.startswith("[") and host.endswith("]")):
        return False
    inner = host[1:-1]
    if inner == "":
        return False
    if inner[0] in ("v", "V"):
        version, dot, rest = inner[1:].partition(".")
        return (
            dot == "."
            and version != ""
            and rest != ""
            and all(c in string.hexdigits for c in version)
            and all(c in IPV_FUTURE_CHARS for c in rest)
        )
    if "%" in inner:
        return False
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        return False
    return True


def _is_uri_host(host: str) -> bool:
    if host == "":
        return False
    if host.startswith("["):
        return _is_ip_literal(host)
    i = 0
    while i < len(host):
        ch = host[i]
        if ch == "%":
            if i + 2 >= len(host) or host[i + 1] not in string.hexdigits or host[i + 2] not in string.hexdigits:
                return False
            i += 3
        elif ch in REG_NAME_CHARS:
            i += 1
        else:
            return False
    return True


def is_https_url(text: str) -> bool:
    """An absolute https URL: the scheme, a non-empty host, printable ASCII and no spaces."""
    if not text.startswith("https://") or not all(33 <= ord(c) < 127 for c in text):
        return False
    authority = text[len("https://"):]
    for stop in "/?#":
        authority = authority.split(stop, 1)[0]
    if authority == "" or authority[0] in ":@":
        return False
    if "@" in authority:
        if authority.count("@") > 1:
            return False
        _, hostport = authority.split("@", 1)
    else:
        hostport = authority
    if hostport == "":
        return False
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return False
        host, tail = hostport[:end + 1], hostport[end + 1:]
        if not _is_ip_literal(host):
            return False
        if tail == "":
            return True
        return tail.startswith(":") and _is_valid_port(tail[1:])
    if ":" in hostport:
        host, port = hostport.split(":", 1)
        return _is_uri_host(host) and _is_valid_port(port)
    return _is_uri_host(hostport)


def is_host_port(text: str) -> bool:
    """Looks like host:port, with no scheme and no path. The port is 1 to 65535."""
    host, sep, port = text.rpartition(":")
    if not sep or not _is_valid_port(port):
        return False
    return _is_host(host)


def is_base64url(text: str) -> bool:
    stripped = text.rstrip("=")
    padding = len(text) - len(stripped)
    if stripped == "" or padding > 2 or (padding > 0 and len(text) % 4 != 0):
        return False
    return all(c in B64URL for c in stripped) and len(stripped) % 4 != 1


def decode_base64url(text: str) -> Optional[bytes]:
    stripped = text.rstrip("=")
    try:
        return base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
    except (binascii.Error, ValueError):
        return None
