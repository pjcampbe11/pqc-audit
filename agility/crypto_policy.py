#!/usr/bin/env python3
"""
crypto_policy.py - STEP 5 example: crypto agility in application code.

THE IDEA
--------
The Dec 2026 problem isn't "P-256 is weak". It's that most code has
`ec.SECP256R1()` hard-coded in a dozen places, so changing algorithms needs a
code release (or a hardware swap). The fix is boring and effective:

  1. Put algorithm choices in ONE policy file (crypto_policy.json).
  2. Code asks the policy for a key / group list instead of naming algorithms.
  3. Code CHECKS existing keys against the policy (`is_allowed`) so old keys
     get flagged and rotated automatically.
  4. Swap algorithms by editing the policy (or pointing CRYPTO_POLICY at a new
     file) and redeploying config, with no code change. When ML-DSA lands in your
     library, it's one new branch in new_signing_key() plus a policy edit.

USAGE
-----
  python3 crypto_policy.py                       # demo: make key, check keys, print groups
  CRYPTO_POLICY=/etc/myapp/policy.json python3 crypto_policy.py
In your own code:
  from crypto_policy import Policy
  pol = Policy.load()
  key = pol.new_signing_key()            # P-384 today, whatever policy says tomorrow
  ok, why = pol.is_allowed(existing_key) # rotate if not ok
  nginx_line = f"ssl_ecdh_curve {pol.tls_groups_string()};"  # feed config templates
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Map policy strings -> library objects. Adding an algorithm = one line here.
CURVES = {"secp384r1": ec.SECP384R1, "secp521r1": ec.SECP521R1, "secp256r1": ec.SECP256R1}


@dataclass
class Policy:
    raw: dict

    @classmethod
    def load(cls, path: str | None = None) -> "Policy":
        """Load from $CRYPTO_POLICY, else crypto_policy.json next to this file."""
        path = path or os.environ.get("CRYPTO_POLICY") or \
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "crypto_policy.json")
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    # ---- generating new keys ------------------------------------------------
    def new_signing_key(self, which: str = "signing_key"):
        """Create a private key of whatever type the policy currently names."""
        spec = self.raw[which]
        if spec["type"] == "ec":
            return ec.generate_private_key(CURVES[spec["curve"]]())
        if spec["type"] == "rsa":
            return rsa.generate_private_key(public_exponent=65537, key_size=int(spec["bits"]))
        if spec["type"] == "ed448":
            return ed448.Ed448PrivateKey.generate()
        # Future: if spec["type"] == "ml-dsa-65": return <library ML-DSA keygen>
        raise ValueError(f"policy names unsupported key type {spec['type']!r}")

    # ---- checking existing keys ---------------------------------------------
    def is_allowed(self, key) -> Tuple[bool, str]:
        """Return (allowed, reason) for a public or private key against 'forbidden'."""
        pub = key.public_key() if hasattr(key, "public_key") else key
        rules = set(self.raw.get("forbidden", []))
        if isinstance(pub, rsa.RSAPublicKey):
            for r in rules:
                if r.startswith("rsa<") and pub.key_size < int(r[4:]):
                    return False, f"RSA-{pub.key_size} is below policy minimum ({r})"
            return True, f"RSA-{pub.key_size}"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if f"ec:{pub.curve.name}" in rules:
                return False, f"curve {pub.curve.name} is forbidden by policy"
            return True, f"EC {pub.curve.name}"
        if isinstance(pub, ed25519.Ed25519PublicKey):
            return ("ed25519" not in rules), "Ed25519"
        if isinstance(pub, dsa.DSAPublicKey):
            return ("dsa" not in rules), "DSA"
        return True, type(pub).__name__

    # ---- strings for config templates ---------------------------------------
    def tls_groups_string(self, cnsa: bool = False) -> str:
        """Colon list for nginx ssl_ecdh_curve / Apache Groups / HAProxy curves."""
        return ":".join(self.raw["tls_groups_cnsa" if cnsa else "tls_groups"])

    def ssh_kex_string(self) -> str:
        """Comma list for sshd_config KexAlgorithms."""
        return ",".join(self.raw["ssh_kex"])


if __name__ == "__main__":
    pol = Policy.load()
    print(f"policy version {pol.raw['version']}")
    k = pol.new_signing_key()
    print("new signing key :", pol.is_allowed(k))
    print("legacy P-256 key:", pol.is_allowed(ec.generate_private_key(ec.SECP256R1())))
    print("legacy RSA-2048 :", pol.is_allowed(rsa.generate_private_key(65537, 2048)))
    print("legacy Ed25519  :", pol.is_allowed(ed25519.Ed25519PrivateKey.generate()))
    print("nginx  :", f"ssl_ecdh_curve {pol.tls_groups_string()};")
    print("sshd   :", f"KexAlgorithms {pol.ssh_kex_string()}")
