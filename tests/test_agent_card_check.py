import base64
import contextlib
import copy
import io
import json
import os
import unittest
from typing import Any, Dict, List, Tuple

from agent_card_check.checks import NOTE, evaluate
from agent_card_check.cli import main
from agent_card_check.model import InputError, parse_card
from agent_card_check.rules import decode_base64url, is_base64url, is_host_port, is_https_url

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


HEADER = b64(json.dumps({"alg": "ES256", "kid": "key-1", "typ": "JOSE", "jku": "https://example.com/keys.json"}))
SIGNATURE = b64("made-up-signature-bytes")


def good() -> Dict[str, Any]:
    return {"name": "Example Agent", "description": "A made-up agent.", "version": "1.0.0",
            "supportedInterfaces": [{"url": "https://agent.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {"streaming": False}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
            "skills": [{"id": "echo", "name": "Echo", "description": "Repeats text.", "tags": []}],
            "provider": {"url": "https://example.com", "organization": "Example Org"},
            "signatures": [{"protected": HEADER, "signature": SIGNATURE}]}


def findings(card: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    return [(p, c, s) for p, c, s, _ in evaluate(card)]


def codes(card: Dict[str, Any]) -> List[str]:
    return [c for _, c, _ in findings(card)]


def changed(**more: Any) -> Dict[str, Any]:
    card = good()
    card.update(more)
    return card


def without(*names: str) -> Dict[str, Any]:
    card = good()
    for name in names:
        del card[name]
    return card


def with_interface(**fields: Any) -> Dict[str, Any]:
    card = good()
    card["supportedInterfaces"] = [dict({"url": "https://agent.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}, **fields)]
    return card


def with_signature(protected: str, signature: str = SIGNATURE) -> Dict[str, Any]:
    return changed(signatures=[{"protected": protected, "signature": signature}])


def run(args: List[str]) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name + ".json")


class AgentCardTests(unittest.TestCase):
    def test_good_card_exits_zero(self) -> None:
        self.assertEqual(findings(good()), [])
        code, out, err = run([sample("good")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "findings: 0 errors, 0 warnings, 0 info" + chr(10) + NOTE + chr(10))
        self.assertIn("NOT verified", NOTE)

    def test_required_card_fields(self) -> None:
        for key in ("name", "description", "version", "supportedInterfaces", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"):
            with self.subTest(key=key):
                self.assertEqual(findings(without(key)), [("$." + key, "missing-field", "error")])
        for key in ("name", "description", "version"):
            for bad in ("", 5, None, ["x"], {}):
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(findings(changed(**{key: bad})), [("$." + key, "wrong-type", "error")])
        for key in ("supportedInterfaces", "defaultInputModes", "defaultOutputModes", "skills"):
            for bad in ([], "x", {}, None):
                with self.subTest(key=key, bad=bad):
                    self.assertIn(("$." + key, "wrong-type", "error"), findings(changed(**{key: bad})))
        for bad in ([], "x", None, 5):
            self.assertEqual(findings(changed(capabilities=bad)), [("$.capabilities", "wrong-type", "error")])
        self.assertEqual(findings(changed(capabilities={})), [])
        self.assertEqual(codes({}), ["missing-field"] * 8)
        code, out, err = run([sample("fields")])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("findings: 8 errors, 0 warnings, 0 info", out)

    def test_interface_rules(self) -> None:
        for binding in ("JSONRPC", "HTTP+JSON"):
            with self.subTest(binding=binding):
                self.assertEqual(findings(with_interface(protocolBinding=binding)), [])
                for url in ("http://agent.example.com/a2a", "ftp://x.example.com", "agent.example.com/a2a", "https://", "https:///x", "https://a b.example.com", "HTTPS://agent.example.com"):
                    self.assertEqual(findings(with_interface(protocolBinding=binding, url=url)), [("$.supportedInterfaces[0].url", "non-https-interface", "error")])
        for url in ("grpc.example.com:443", "localhost:1", "10.0.0.1:65535", "[::1]:50051", "a-b.example.com:8080"):
            with self.subTest(url=url):
                self.assertEqual(findings(with_interface(protocolBinding="GRPC", url=url)), [])
        for url in ("https://grpc.example.com", "grpc.example.com", "grpc.example.com:0", "grpc.example.com:65536", "grpc.example.com:x", ":443", "a/b:443", "[]:443", "grpc.example.com:"):
            with self.subTest(url=url):
                self.assertEqual(findings(with_interface(protocolBinding="GRPC", url=url)), [("$.supportedInterfaces[0].url", "bad-grpc-address", "error")])
        info = findings(with_interface(protocolBinding="WEBSOCKET", url="wss://x.example.com"))
        self.assertEqual(info, [("$.supportedInterfaces[0].protocolBinding", "unknown-binding", "info")])
        self.assertEqual(findings(with_interface(protocolBinding="jsonrpc", url="http://x")), [("$.supportedInterfaces[0].protocolBinding", "unknown-binding", "info")])
        for key in ("url", "protocolBinding", "protocolVersion"):
            card = with_interface()
            del card["supportedInterfaces"][0][key]
            self.assertEqual(findings(card), [("$.supportedInterfaces[0]." + key, "missing-field", "error")])
            card["supportedInterfaces"][0][key] = ""
            self.assertEqual(findings(card), [("$.supportedInterfaces[0]." + key, "wrong-type", "error")])
        self.assertEqual(findings(changed(supportedInterfaces=[5])), [("$.supportedInterfaces[0]", "wrong-type", "error")])
        self.assertTrue(is_https_url("https://a.example.com:8443/x?y#z") and not is_https_url("https://:443/x") and not is_https_url("https://@x"))
        for url in ("https://user@", "https://user@:443", "https://user:pass@", "https://user@:443/a", "https://example.com:", "https://example.com:99999", "https://example.com:" + "9" * 5000, "https://example.com:000000", "https://example.com:0000065536", "https://[::1", "https://[]:443", "https://[not-ipv6]/", "https://[v1.]/", "https://example%2Gcom/", "https://example%2/", "https://a" + "@" + "b" + "@" + "c.example.com"):
            with self.subTest(bad_https=url):
                self.assertFalse(is_https_url(url))
                self.assertEqual(findings(with_interface(protocolBinding="JSONRPC", url=url)), [("$.supportedInterfaces[0].url", "non-https-interface", "error")])
        for url in ("https://user" + "@" + "example.com/a", "https://[::1]:8443/a", "https://example%2Ecom/path", "https://[v1.a]/", "https://[V1A.a:b_~]/x", "https://example.com:000001/a", "https://example.com:" + "0" * 5000 + "65535/a"):
            with self.subTest(good_https=url):
                self.assertTrue(is_https_url(url))
                self.assertEqual(findings(with_interface(protocolBinding="JSONRPC", url=url)), [])
        oversized_grpc = "grpc.example.com:" + "9" * 5000
        self.assertFalse(is_host_port(oversized_grpc))
        self.assertEqual(findings(with_interface(protocolBinding="GRPC", url=oversized_grpc)), [("$.supportedInterfaces[0].url", "bad-grpc-address", "error")])
        self.assertTrue(is_host_port("host:1") and is_host_port("host:000001") and is_host_port("host:" + "0" * 5000 + "1") and not is_host_port("host:000000") and not is_host_port("host:0000065536") and not is_host_port("host"))
        code, out, err = run([sample("interfaces")])
        self.assertEqual((code, err), (1, ""))
        only_info = changed(supportedInterfaces=[{"url": "wss://x.example.com", "protocolBinding": "WEBSOCKET", "protocolVersion": "1.0"}])
        self.assertEqual([s for _, _, s in findings(only_info)], ["info"])

    def test_skill_and_provider_rules(self) -> None:
        skill = {"id": "a", "name": "A", "description": "d", "tags": []}
        self.assertEqual(findings(changed(skills=[skill])), [])
        for key in ("id", "name", "description"):
            gone = dict(skill)
            del gone[key]
            self.assertEqual(findings(changed(skills=[gone])), [("$.skills[0]." + key, "missing-field", "error")])
            self.assertEqual(findings(changed(skills=[dict(skill, **{key: ""})])), [("$.skills[0]." + key, "wrong-type", "error")])
        no_tags = dict(skill)
        del no_tags["tags"]
        self.assertEqual(findings(changed(skills=[no_tags])), [("$.skills[0].tags", "missing-field", "error")])
        self.assertEqual(findings(changed(skills=[dict(skill, tags="x")])), [("$.skills[0].tags", "wrong-type", "error")])
        self.assertEqual(findings(changed(skills=[dict(skill, tags=["x"])])), [])
        self.assertEqual(findings(changed(skills=[skill, dict(skill, name="B")])), [("$.skills[1].id", "duplicate-skill-id", "error")])
        self.assertEqual(findings(changed(skills=[skill, dict(skill, id="b"), dict(skill)])), [("$.skills[2].id", "duplicate-skill-id", "error")])
        self.assertEqual(findings(changed(skills=[7])), [("$.skills[0]", "wrong-type", "error")])
        self.assertEqual(findings(without("provider")), [])
        self.assertEqual(findings(changed(provider={"url": "https://example.com", "organization": "Org"})), [])
        self.assertEqual(findings(changed(provider={"organization": "Org"})), [("$.provider.url", "missing-field", "error")])
        self.assertEqual(findings(changed(provider={"url": "https://example.com", "organization": ""})), [("$.provider.organization", "wrong-type", "error")])
        self.assertEqual(codes(changed(provider={})), ["missing-field", "missing-field"])
        self.assertEqual(findings(changed(provider=[])), [("$.provider", "wrong-type", "error")])
        self.assertEqual(run([sample("skills")])[0], 1)

    def test_signature_shape(self) -> None:
        self.assertEqual(findings(with_signature(HEADER)), [])
        self.assertEqual(findings(without("signatures")), [])
        self.assertEqual(findings(changed(signatures=[])), [])
        self.assertEqual(findings(changed(signatures="x")), [("$.signatures", "wrong-type", "error")])
        self.assertEqual(findings(changed(signatures=[3])), [("$.signatures[0]", "wrong-type", "error")])
        padded = base64.urlsafe_b64encode(b"ab").decode("ascii")
        self.assertTrue(padded.endswith("=") and is_base64url(padded) and is_base64url(padded.rstrip("=")))
        for text in ("", "=", "a", "a+b/", "ab$d", "abcde", "abc==", "ab=c", "ab ", "abcd===" ):
            with self.subTest(text=text):
                self.assertFalse(is_base64url(text))
        self.assertEqual(decode_base64url(b64("hello")), b"hello")
        self.assertEqual(findings(with_signature("a+b/")), [("$.signatures[0].protected", "bad-base64url", "error")])
        self.assertEqual(findings(with_signature(HEADER, "abc$")), [("$.signatures[0].signature", "bad-base64url", "error")])
        self.assertEqual(findings(with_signature(HEADER, "a")), [("$.signatures[0].signature", "bad-base64url", "error")])
        self.assertEqual(findings(changed(signatures=[{"protected": HEADER}])), [("$.signatures[0].signature", "missing-field", "error")])
        self.assertEqual(findings(changed(signatures=[{"signature": SIGNATURE}])), [("$.signatures[0].protected", "missing-field", "error")])
        self.assertEqual(findings(changed(signatures=[{"protected": 5, "signature": SIGNATURE}])), [("$.signatures[0].protected", "wrong-type", "error")])
        at = "$.signatures[0].protected"
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "ES256", "kid": "k"})))), [])
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "ES256"})))), [(at, "missing-header-field", "error")])
        self.assertEqual(findings(with_signature(b64(json.dumps({"kid": "k"})))), [(at, "missing-header-field", "error")])
        self.assertEqual(codes(with_signature(b64("{}"))), ["missing-header-field", "missing-header-field"])
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": 5, "kid": ""})))), [(at, "missing-header-field", "error")] * 2)
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "a", "kid": "k", "typ": "JWT"})))), [(at, "unusual-typ", "info")])
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "a", "kid": "k", "typ": "JOSE"})))), [])
        for bad_jku in ("http://x.example.com", "https://user@", "https://user@:443"):
            with self.subTest(bad_jku=bad_jku):
                self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "a", "kid": "k", "jku": bad_jku})))), [(at, "non-https-jku", "error")])
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "a", "kid": "k", "jku": 5})))), [(at, "non-https-jku", "error")])
        self.assertEqual(findings(with_signature(b64(json.dumps({"alg": "a", "kid": "k", "jku": "https://x.example.com/k"})))), [])
        for text in ("[1, 2]", "not json", "5", "null", '{"a": 1, "a": 2}', "{", "NaN", '{"a": 1e999999999999999999999999999999999999999}'):
            with self.subTest(text=text):
                self.assertEqual(findings(with_signature(b64(text))), [(at, "bad-protected-header", "error")])
        self.assertEqual(findings(with_signature(base64.urlsafe_b64encode(bytes([255, 254])).decode("ascii"))), [(at, "bad-protected-header", "error")])
        self.assertEqual(run([sample("signatures")])[0], 1)

    def test_renamed_field_and_exit_codes(self) -> None:
        card = changed(supportsAuthenticatedExtendedCard=True)
        self.assertEqual(findings(card), [("$.supportsAuthenticatedExtendedCard", "renamed-field", "warn")])
        code, out, err = run([sample("renamed")])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("capabilities.extendedAgentCard", out)
        self.assertIn("findings: 0 errors, 1 warnings, 0 info", out)
        self.assertEqual(findings(changed(capabilities={"extendedAgentCard": True})), [])
        both = changed(supportsAuthenticatedExtendedCard=True, name="")
        self.assertEqual([c for _, c, _ in findings(both)], ["wrong-type", "renamed-field"])
        unchanged = copy.deepcopy(card)
        evaluate(card)
        self.assertEqual(card, unchanged)

    def test_invalid_json_and_root(self) -> None:
        root, found = parse_card(json.dumps(good()).encode("utf-8"))
        self.assertTrue(root is not None and found == [])
        cases = [(b"", "invalid-json"), (b'{"name": ', "invalid-json"), (b"[]", "not-object"), (b'"x"', "not-object"), (b"null", "not-object"), (b"5", "not-object"),
                 (b'{"a": 1, "a": 2}', "invalid-json"), (b'{"a": NaN}', "invalid-json"), (b'{"a": 1e999999999999999999999999999999999999999}', "invalid-json"), (b"[" * 100000, "invalid-json"), (bytes([255, 254]), "invalid-json")]
        for data, code in cases:
            with self.subTest(code=code, size=len(data)):
                card, found = parse_card(data)
                self.assertIsNone(card)
                self.assertEqual([(p, c, s) for p, c, s, _ in found], [("$", code, "error")])
        with self.assertRaises(InputError):
            parse_card(b" " * 1000001)
        self.assertEqual(run([sample("invalid")])[0], 1)
        self.assertEqual(run([sample("not_object")])[0], 1)

    def test_cli_output_and_exit_codes(self) -> None:
        usage = "error: expected CARD_JSON" + chr(10)
        for args in ([], ["a", "b"], [""], ["--bogus"]):
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])
        missing = sample("missing")
        self.assertEqual(run([missing]), [2, "", "error: %s: cannot read file" % missing + chr(10)])
        path = sample("skills")
        code, out, err = run([path])
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        self.assertEqual(len(lines), 9)
        self.assertEqual(lines[0], "%s $.skills[0].tags missing-field error: the field tags is missing" % path)
        self.assertEqual(lines[-2], "findings: 7 errors, 0 warnings, 0 info")
        self.assertEqual(lines[-1], NOTE)
        for name in os.listdir(os.path.join(ROOT, "samples")):
            result = run([os.path.join(ROOT, "samples", name)])
            self.assertTrue(all(32 <= ord(ch) < 127 or ch == chr(10) for ch in str(result[1]) + str(result[2])))


if __name__ == "__main__":
    unittest.main()
