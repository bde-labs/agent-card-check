import base64
import binascii
import string
from typing import Optional

B64URL = string.ascii_letters + string.digits + "-_"
HOST_CHARS = string.ascii_letters + string.digits + ".-"
HTTP_BINDINGS = ("JSONRPC", "HTTP+JSON")
GRPC_BINDING = "GRPC"
TYPICAL_TYP = "JOSE"


def is_https_url(text: str) -> bool:
    """An absolute https URL: the scheme, a non-empty host, printable ASCII and no spaces."""
    if not text.startswith("https://") or not all(33 <= ord(c) < 127 for c in text):
        return False
    rest = text[len("https://"):]
    for stop in "/?#":
        rest = rest.split(stop, 1)[0]
    return rest != "" and rest[0] not in ":@"


def is_host_port(text: str) -> bool:
    """Looks like host:port, with no scheme and no path. The port is 1 to 65535."""
    host, sep, port = text.rpartition(":")
    if not sep or not port.isdigit() or not port.isascii() or not 1 <= int(port) <= 65535:
        return False
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        return inner != "" and all(c in string.hexdigits + ":." for c in inner)
    return host != "" and all(c in HOST_CHARS for c in host)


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
