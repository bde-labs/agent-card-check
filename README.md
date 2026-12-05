# agent-card-check

Offline structure check for synthetic A2A v1.0 Agent Card JSON files.

[![Checks](https://github.com/bde-labs/agent-card-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/agent-card-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own card
uvx --from git+https://github.com/bde-labs/agent-card-check agent-card-check path/to/agent-card.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/agent-card-check
agent-card-check path/to/agent-card.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/agent-card-check.git && cd agent-card-check
python3 -B -m agent_card_check samples/good.json
```

The bundled sample exits 0:

```
findings: 0 errors, 0 warnings, 0 info
note: structure only; signatures are NOT verified and nothing here says an agent is safe or trustworthy
```

The command is `python3 -B -m agent_card_check CARD_JSON`. One JSON path. `--bogus`, a missing path, or no path exits 2.

This is an offline checker for a saved A2A "Agent Card" (the `agent-card.json` file an AI agent publishes). It checks that the fields the Agent2Agent protocol version 1.0 marks as required are there and well shaped, and that any signature entry is shaped correctly. It reads one file, fetches nothing and fetches no key. **It does NOT verify any signature, and a clean result does not say an agent is safe or trustworthy.** The sample cards are invented (example.com style names, no real agent, endpoint or key). No specification text is copied; the rules follow the A2A protocol repository (`specification/a2a.proto`, Apache-2.0) and the specification at https://a2a-protocol.org/latest/specification/.

## Use

    python3 -B -m agent_card_check CARD_JSON
    bash check

Output is one line per finding, `<file> <path> <code> <severity>: <text>`, then `findings: E errors, W warnings, I info` and a fixed note line that says signatures are not verified. Exit 0 when there is no error (warnings and info lines do not change it), 1 when there is at least one error (including invalid JSON or a root that is not an object), 2 for a bad usage, an unreadable file or a file over 1,000,000 bytes.

## Rules

- Card: `name`, `description` and `version` are non-empty strings; `supportedInterfaces`, `defaultInputModes`, `defaultOutputModes` and `skills` are non-empty arrays; `capabilities` is an object. A missing field is `missing-field`, a wrong type or an empty value is `wrong-type`.
- Interfaces: each entry has non-empty `url`, `protocolBinding` and `protocolVersion`. For `JSONRPC` and `HTTP+JSON` the `url` must be an absolute https:// URL (`non-https-interface`); for `GRPC` it must look like host:port (`bad-grpc-address`). Any other binding string is allowed because the field is an open string, and is listed as an `unknown-binding` info line.
- Skills: each has non-empty `id`, `name` and `description` and a `tags` array that may be empty but not missing; a repeated `id` is `duplicate-skill-id`. If `provider` is present its `url` and `organization` are non-empty.
- Signatures (shape only): each entry has `protected` and `signature` as base64url text (letters, digits, - and _, with optional = padding, no + or /): `bad-base64url`. `protected` must decode to a JSON object (`bad-protected-header`) with non-empty string `alg` and `kid` (`missing-header-field`); a `typ` other than JOSE is an `unusual-typ` info line; a `jku` must be an absolute https:// URL (`non-https-jku`).
- Renamed field: `supportsAuthenticatedExtendedCard` is the pre-1.0 name; the checker warns (`renamed-field`) that v1.0 uses `capabilities.extendedAgentCard`.
- JSON: invalid JSON, a repeated key, NaN or Infinity, a file that is not UTF-8, or a root that is not an object is one finding (`invalid-json` or `not-object`) with exit 1, never a crash.

## Open facts and the choices made here

The specification text read does not forbid `alg` of none and does not tie `jku` to the card's origin, so the tool does not claim to check either. Whether every name in `securityRequirements` must exist in `securitySchemes` was not found and is not checked. Cards in the older v0.3 shape were not examined. Out of scope: fetching a card, verifying a signature, RFC 8785 canonicalization, `securitySchemes`, task or message payloads and the runtime protocol.

## Contributing

Bug reports and sanitized Agent Card fixtures are welcome. Open an [issue](https://github.com/bde-labs/agent-card-check/issues) or start a [discussion](https://github.com/bde-labs/agent-card-check/discussions). Run `bash check` from the repository root to verify all tests offline.
