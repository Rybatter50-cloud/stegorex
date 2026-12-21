#!/usr/bin/env python3
"""Sign a Stegosaurus Rex registry document with the project Ed25519 key.

Usage:
    python3 tools/sign_registry.py <registry.json> <private_key.pem> [out_envelope.json]

Produces {"registry": <doc>, "signature": "<base64 Ed25519 signature over canonical JSON>"}
which `stegorex --registry-update file:///.../envelope.json` or an HTTPS URL can serve.
Verification uses the pinned public key in stegosaurus_rex/registry_data/registry_pubkey.pem
(or an explicit --registry-pubkey PEM).  Fail-closed: a bad/missing signature keeps
the bundled registry.
"""
import base64
import json
import sys

from cryptography.hazmat.primitives import serialization


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    src, key_path = sys.argv[1], sys.argv[2]
    out_path = sys.argv[3] if len(sys.argv) > 3 else None
    with open(src, "rb") as fh:
        doc = json.loads(fh.read().decode("utf-8"))
    with open(key_path, "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=None)
    sig = base64.b64encode(key.sign(canonical_json_bytes(doc))).decode("ascii")
    envelope = {"registry": doc, "signature": sig}
    data = json.dumps(envelope, indent=2, ensure_ascii=False)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(data + "\n")
    else:
        print(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
