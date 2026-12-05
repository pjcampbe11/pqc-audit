#!/usr/bin/env python3
"""
pqc_audit.py - Cryptographic inventory / exposure scanner for the Dec 2026
               256-bit ECC + post-quantum migration push.

WHAT IT DOES (maps to the 5-step plan)
--------------------------------------
  Step 1  Inventory   - finds where P-256, Ed25519/X25519, RSA-1024, DSA, etc.
                        are in use: on live TLS/SSH endpoints AND in files on disk
                        (certs, keys, SSH keys, server configs, Windows cert store).
  Step 2  CA chains   - for every TLS endpoint, pulls the full certificate chain,
                        finds the trust anchor (root) in the local trust store, and
                        flags any CA key on P-256 (Chrome distrust date: 2027-03-15).
  Step 3  Hybrid KEX  - asks each TLS server, one key-exchange group at a time,
                        whether it supports X25519MLKEM768 and the other hybrid /
                        classical groups; asks each SSH server which KEX algorithms
                        it offers (mlkem768x25519-sha256, sntrup761x25519-sha512).
  Steps 4/5 are configuration work - see the configs/ folder and README.md.

HOW THE TLS GROUP PROBE WORKS (no OpenSSL 3.5 needed)
-----------------------------------------------------
  We hand-build a TLS 1.3 ClientHello that lists exactly ONE group in
  "supported_groups" and sends an EMPTY "key_share". A server that supports
  the group must answer with a HelloRetryRequest naming that group (RFC 8446
  4.1.4). A server that does not support it answers with a handshake_failure
  alert. We never complete a handshake, never send key material, and never
  need ML-KEM code on this machine - so this works from any Python 3.8+.

TARGET INPUT
------------
  Targets can come from any mix of:
    * positional args:     pqc_audit.py scan example.com 10.0.0.5:8443
    * text file (-i):      one target per line (# comments ok, commas/spaces ok)
    * CSV file  (-i):      header column named host/hostname/domain/ip/target/
                           url/fqdn/address/site (+ optional port / proto columns);
                           if no recognised header, the first column is used
    * stdin:               -i -
  Accepted target forms:
    example.com            -> default ports (--ports, default 443)
    example.com:8443       -> that port only
    https://example.com/x  -> 443 (scheme + path stripped)
    ssh://host[:2222]      -> SSH probe
    10.0.0.5, [2001:db8::1]:443, 2001:db8::1
    10.0.0.0/28            -> expanded (capped by --max-cidr-hosts)

LEGAL / SAFETY
--------------
  The probes are ordinary handshakes, the same traffic a browser or ssh client
  sends. Still: only scan systems you own or are authorised to test.
  The file scanner NEVER prints or stores private key material - only the
  algorithm, size/curve and file path.

DEPENDENCIES
------------
  Python 3.8+  and  `pip install cryptography`  (for parsing certs/keys).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit
import warnings

# We intentionally allow TLS 1.0 (to *observe* legacy servers) and we load whatever
# certs are in OS trust stores (some old roots have non-RFC serials). Neither
# warning is actionable for the person running an audit, so keep output clean.
warnings.filterwarnings("ignore", category=DeprecationWarning)
warnings.filterwarnings("ignore", message=".*serial number which wasn't positive.*")

try:
    # `cryptography` does all X.509 / key parsing. Everything else is stdlib.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import (
        dh, dsa, ec, ed448, ed25519, rsa, x448, x25519,
    )
except ImportError:  # pragma: no cover - friendly message instead of a traceback
    sys.stderr.write("This tool needs the 'cryptography' package:  pip install cryptography\n")
    sys.exit(3)

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Severity model
# --------------------------------------------------------------------------- #
# These levels are this tool's own triage scale, built from the Dec 2026
# guidance (NSA CNSA 1.0/2.0 lists, Chrome P-256 CA distrust, NSA's RSA-3072
# stopgap advice, RSA-1024 practical weakness). Tune them to your own policy.
#
#   HIGH    act now: RSA<2048, DSA, P-256 CA key in a chain, TLS<=1.1,
#           SSH SHA-1 KEX / ssh-dss
#   MEDIUM  migrate soon: 256-bit ECC leaf/host keys (P-256, Ed25519, X25519),
#           no PQ-hybrid key exchange offered, no TLS 1.3
#   LOW     stopgap upgrade: RSA-2048 (NSA suggests 3072 as interim)
#   OK      P-384/P-521, Ed448/X448, RSA>=3072, hybrid KEX offered
#   INFO    context only (negotiated version, preferred group, config lines)
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "OK": 3, "INFO": 4, "ERROR": 5}


@dataclass
class Finding:
    """One row of output. Every probe/scanner yields a list of these."""
    target: str            # host:port, ssh://host:port, or file path
    kind: str              # tls-cert | tls-group | tls-version | ssh-kex | ssh-hostkey |
                           # file-cert | file-key | file-sshkey | config | cert-store | error
    item: str              # what was examined (cert subject, group name, config line...)
    algorithm: str         # e.g. "EC secp256r1", "RSA", "X25519MLKEM768"
    detail: str = ""       # size/role/extra context
    severity: str = "INFO"
    recommendation: str = ""

    def sort_key(self):
        return (SEVERITY_ORDER.get(self.severity, 9), self.target, self.kind)


# --------------------------------------------------------------------------- #
# Target parsing  (CLI args, text files, CSV, stdin, URLs, CIDRs)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Target:
    host: str
    port: int
    proto: str             # "tls" or "ssh"

    def label(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host  # bracket IPv6
        return f"ssh://{h}:{self.port}" if self.proto == "ssh" else f"{h}:{self.port}"


# CSV header names we recognise as "the host column" (case-insensitive).
# Listed in PRIORITY order: if a CSV has both "fqdn" and "ip", fqdn wins.
# (Generic words like "name" are deliberately excluded - they're usually labels.)
HOST_COLUMNS = ("target", "host", "hostname", "fqdn", "domain", "url", "site",
                "server", "ip", "ip_address", "address")
PORT_COLUMNS = ("port",)
PROTO_COLUMNS = ("proto", "protocol", "service", "scheme")


def _split_host_port(raw: str) -> Tuple[str, Optional[int], Optional[str]]:
    """
    Turn one raw target string into (host, port-or-None, proto-or-None).
    Handles URLs, ssh://, [v6]:port, bare v6, host:port and bare hosts.
    """
    raw = raw.strip()
    proto = None

    # URLs / schemes: let urllib do the hard parsing (it understands [v6]:port).
    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        proto = "ssh" if scheme in ("ssh", "sftp") else "tls"
        default = {"https": 443, "ssh": 22, "sftp": 22, "ldaps": 636,
                   "imaps": 993, "smtps": 465, "pop3s": 995}.get(scheme)
        port = parts.port or default
        return parts.hostname or "", port, proto

    # [IPv6]:port   or   [IPv6]
    m = re.fullmatch(r"\[([0-9a-fA-F:.%]+)\](?::(\d+))?", raw)
    if m:
        return m.group(1), int(m.group(2)) if m.group(2) else None, None

    # Bare IPv6 (more than one colon, no brackets) -> no port possible.
    if raw.count(":") > 1:
        return raw, None, None

    # host:port
    if ":" in raw:
        host, _, port = raw.rpartition(":")
        if port.isdigit():
            return host, int(port), None

    return raw, None, None


def _expand(host: str, max_cidr: int) -> List[str]:
    """Expand a CIDR (10.0.0.0/30) into host IPs; pass anything else through."""
    if "/" in host:
        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError:
            return [host]
        if net.num_addresses > max_cidr:
            raise ValueError(f"{host} has {net.num_addresses} addresses; "
                             f"raise --max-cidr-hosts (currently {max_cidr}) if you mean it")
        hosts = list(net.hosts()) or [net.network_address]  # /32 or /128 -> itself
        return [str(h) for h in hosts]
    return [host]


def build_targets(raw_items: Iterable[Tuple[str, Optional[int], Optional[str]]],
                  default_ports: List[int], ssh_ports: List[int],
                  max_cidr: int) -> List[Target]:
    """
    raw_items: (target-string, port-override-or-None, proto-override-or-None)
    A target with no explicit port gets every port in default_ports.
    Protocol: explicit (ssh:// or CSV proto column) wins; otherwise a port in
    ssh_ports means SSH, anything else means TLS.
    """
    out, seen = [], set()
    for raw, port_override, proto_override in raw_items:
        host, port, proto = _split_host_port(raw)
        if not host:
            continue
        port = port_override or port
        proto = (proto_override or proto or "").lower() or None
        if proto in ("https", "tls", "ssl"):
            proto = "tls"
        for h in _expand(host, max_cidr):
            ports = [port] if port else (default_ports if proto != "ssh" else ssh_ports[:1])
            for p in ports:
                pr = proto or ("ssh" if p in ssh_ports else "tls")
                t = Target(h, int(p), pr)
                if t not in seen:          # de-duplicate across all sources
                    seen.add(t)
                    out.append(t)
    return out


def read_target_file(path: str) -> List[Tuple[str, Optional[int], Optional[str]]]:
    """
    Read targets from a .txt / .csv file, or '-' for stdin.
    CSV detection: .csv extension OR the first non-comment line contains a comma
    AND a recognised header name.
    """
    text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8-sig").read()
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        return []

    first = [c.strip().lower() for c in lines[0].split(",")]
    has_header = any(c in HOST_COLUMNS for c in first)
    looks_csv = path.lower().endswith(".csv") or ("," in lines[0] and has_header)

    items: List[Tuple[str, Optional[int], Optional[str]]] = []
    if looks_csv:
        reader = csv.reader(io.StringIO("\n".join(lines)))
        rows = list(reader)
        if has_header:
            header = [c.strip().lower() for c in rows[0]]
            # pick the highest-priority host column present, not merely the leftmost
            hcol = min((HOST_COLUMNS.index(c), i) for i, c in enumerate(header) if c in HOST_COLUMNS)[1]
            pcol = next((i for i, c in enumerate(header) if c in PORT_COLUMNS), None)
            rcol = next((i for i, c in enumerate(header) if c in PROTO_COLUMNS), None)
            rows = rows[1:]
        else:
            # Headerless CSV: column 1 = host; column 2 = port if it's numeric.
            hcol, rcol = 0, None
            pcol = 1 if rows and len(rows[0]) > 1 and rows[0][1].strip().isdigit() else None
        for r in rows:
            if len(r) <= hcol or not r[hcol].strip():
                continue
            port = None
            if pcol is not None and len(r) > pcol and r[pcol].strip().isdigit():
                port = int(r[pcol].strip())
            proto = r[rcol].strip() if rcol is not None and len(r) > rcol and r[rcol].strip() else None
            items.append((r[hcol].strip(), port, proto))
    else:
        # Plain list: allow several targets per line separated by spaces/commas.
        for l in lines:
            for tok in re.split(r"[\s,;]+", l.split("#", 1)[0].strip()):
                if tok:
                    items.append((tok, None, None))
    return items


# --------------------------------------------------------------------------- #
# Key / certificate classification (shared by TLS, file and cert-store scans)
# --------------------------------------------------------------------------- #
def classify_key(pub, role: str = "leaf") -> Tuple[str, str, str, str]:
    """
    Return (algorithm, detail, severity, recommendation) for a public key.
    `role` matters for P-256: a P-256 *CA* key is HIGH because Chrome stops
    trusting P-256 CA keys on 2027-03-15; a P-256 leaf key is MEDIUM.
    """
    is_ca = role in ("intermediate", "root", "trust-anchor", "ca")

    if isinstance(pub, rsa.RSAPublicKey):
        bits = pub.key_size
        if bits < 2048:
            return "RSA", f"{bits}-bit", "HIGH", "Retire now; RSA-1024-class keys are within reach of GPU fleets. Reissue RSA-3072+ or P-384."
        if bits < 3072:
            return "RSA", f"{bits}-bit", "LOW", "Not implicated, but NSA's interim advice is RSA-3072+. Plan the reissue."
        return "RSA", f"{bits}-bit", "OK", ""

    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve = pub.curve.name
        if curve == "secp256r1":
            if is_ca:
                return "EC secp256r1 (P-256)", role, "HIGH", "P-256 CA key: Chrome distrusts these from 2027-03-15. Move to a chain on a P-384 (or RSA-3072+) CA."
            return "EC secp256r1 (P-256)", role, "MEDIUM", "256-bit ECC is the implicated class. Reissue on P-384 (or RSA-3072+)."
        if curve in ("secp384r1", "secp521r1"):
            return f"EC {curve}", role, "OK", ""
        return f"EC {curve}", role, "MEDIUM", "Non-CNSA curve. Move to P-384/P-521 or PQC."

    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", role, "MEDIUM", "256-bit-class curve called out by NSA (EdDSA). Plan a move to P-384/RSA-3072+ now, PQC (ML-DSA) when supported."
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", role, "OK", ""
    if isinstance(pub, x25519.X25519PublicKey):
        return "X25519", role, "MEDIUM", "Use only inside a hybrid (X25519MLKEM768), not alone."
    if isinstance(pub, x448.X448PublicKey):
        return "X448", role, "OK", ""
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", f"{pub.key_size}-bit", "HIGH", "Finite-field DSA: deprecated. Replace."
    if isinstance(pub, dh.DHPublicKey):
        return "DH", f"{pub.key_size}-bit", "HIGH", "Finite-field DH key: deprecated. Replace."

    # Anything else (ML-DSA, SLH-DSA, unknown OIDs) - report the type name.
    return type(pub).__name__, role, "INFO", "Unrecognised key type (possibly PQC). Verify manually."


def cert_subject(cert: "x509.Certificate") -> str:
    try:
        return cert.subject.rfc4514_string() or "(empty subject)"
    except Exception:
        return "(unparseable subject)"


def classify_cert(cert: "x509.Certificate", role: str) -> Tuple[str, str, str, str]:
    """classify_key() on the cert's public key, with PQC OID fallback."""
    try:
        pub = cert.public_key()
    except Exception:
        # cryptography can't load the key (e.g. an ML-DSA cert on an older build)
        oid = getattr(cert, "public_key_algorithm_oid", None)
        return (f"unsupported key OID {getattr(oid, 'dotted_string', '?')}", role,
                "INFO", "Possibly a PQC certificate. Verify with a current OpenSSL.")
    alg, detail, sev, rec = classify_key(pub, role)
    # Expiry is useful context for planning reissues.
    try:
        exp = cert.not_valid_after_utc.date().isoformat()
    except AttributeError:
        exp = cert.not_valid_after.date().isoformat()
    return alg, f"{detail}; expires {exp}", sev, rec


# --------------------------------------------------------------------------- #
# Trust store loading (used to find the root a server chain anchors to)
# --------------------------------------------------------------------------- #
_TRUST_STORE: Optional[List["x509.Certificate"]] = None

COMMON_CA_FILES = [
    "/etc/ssl/certs/ca-certificates.crt",      # Debian/Ubuntu/Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",        # RHEL/CentOS/Fedora
    "/etc/ssl/ca-bundle.pem",                  # openSUSE
    "/etc/ssl/cert.pem",                       # macOS, BSD
    "/usr/local/etc/openssl/cert.pem",         # Homebrew
]


def load_trust_store(extra_bundle: Optional[str] = None) -> List["x509.Certificate"]:
    """Load roots from: --ca-bundle, certifi, OS bundle files, Windows ROOT/CA stores."""
    global _TRUST_STORE
    if _TRUST_STORE is not None:
        return _TRUST_STORE
    certs: List[x509.Certificate] = []
    files = [extra_bundle] if extra_bundle else []
    try:
        import certifi  # optional; ships Mozilla's root list
        files.append(certifi.where())
    except ImportError:
        pass
    paths = ssl.get_default_verify_paths()
    files += [paths.cafile, paths.openssl_cafile] + COMMON_CA_FILES
    for f in dict.fromkeys(x for x in files if x):      # de-dup, keep order
        if os.path.isfile(f):
            try:
                with open(f, "rb") as fh:
                    certs.extend(x509.load_pem_x509_certificates(fh.read()))
            except Exception:
                pass
    if sys.platform == "win32":                          # Windows certificate stores
        for store in ("ROOT", "CA"):
            for der, enc, _trust in ssl.enum_certificates(store):
                if enc == "x509_asn":
                    try:
                        certs.append(x509.load_der_x509_certificate(der))
                    except Exception:
                        pass
    _TRUST_STORE = certs
    return certs


def find_issuer(cert: "x509.Certificate", store: List["x509.Certificate"]) -> Optional["x509.Certificate"]:
    """Find the cert in `store` that actually signed `cert` (name match + signature check)."""
    for ca in store:
        if ca.subject == cert.issuer:
            try:
                cert.verify_directly_issued_by(ca)   # cryptography >= 40
                return ca
            except Exception:
                continue                            # same name, different key (cross-signs)
    return None


# --------------------------------------------------------------------------- #
# TLS probing
# --------------------------------------------------------------------------- #
# IANA TLS Supported Groups codepoints that matter for this migration.
TLS_GROUPS = {
    0x11EC: "X25519MLKEM768",       # hybrid - the one the NSA said you may use
    0x11EB: "SecP256r1MLKEM768",    # hybrid
    0x11ED: "SecP384r1MLKEM1024",   # hybrid - the CNSA 2.0 choice
    0x0200: "MLKEM512",             # pure PQ (rare)
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",  # obsolete pre-standard hybrid; should be gone
    0x001D: "x25519",
    0x001E: "x448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}
HYBRID_OR_PQ = {0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202}
# Special ServerHello.random value that marks a HelloRetryRequest (RFC 8446 4.1.3).
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def _ext(ext_type: int, data: bytes) -> bytes:
    """Encode one TLS extension: type(2) | length(2) | data."""
    return struct.pack("!HH", ext_type, len(data)) + data


def build_client_hello(server_name: Optional[str], groups: List[int]) -> bytes:
    """
    Build a TLS 1.3-only ClientHello listing `groups` and an EMPTY key_share.
    The server is therefore forced to either send HelloRetryRequest (choosing
    one of our groups) or abort with an alert. That reply is all we need.
    """
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        # server_name_list: list_len(2) | type(1)=host_name | name_len(2) | name
        sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
        exts += _ext(0x0000, sni)
    exts += _ext(0x002B, b"\x02\x03\x04")                          # supported_versions: TLS1.3
    g = b"".join(struct.pack("!H", x) for x in groups)
    exts += _ext(0x000A, struct.pack("!H", len(g)) + g)            # supported_groups
    exts += _ext(0x0033, struct.pack("!H", 0))                      # key_share: empty list
    sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            0x0807, 0x0808, 0x0904, 0x0905, 0x0906]                 # incl. ML-DSA codepoints
    s = b"".join(struct.pack("!H", x) for x in sigs)
    exts += _ext(0x000D, struct.pack("!H", len(s)) + s)            # signature_algorithms
    exts += _ext(0x002D, b"\x01\x01")                               # psk_key_exchange_modes

    body = b"\x03\x03" + os.urandom(32)                             # legacy_version + random
    body += b"\x20" + os.urandom(32)                                # legacy_session_id (32B)
    suites = b"\x13\x01\x13\x02\x13\x03"                            # TLS 1.3 suites only
    body += struct.pack("!H", len(suites)) + suites
    body += b"\x01\x00"                                             # compression: null
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body          # handshake type 1
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs        # record layer


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def probe_group(host: str, port: int, sni: Optional[str], groups: List[int],
                timeout: float) -> Tuple[str, Optional[int]]:
    """
    Send one ClientHello. Returns (outcome, selected_group):
      ("hrr", g)    server picked group g via HelloRetryRequest -> supported
      ("sh", g)     plain ServerHello naming g (shouldn't happen w/ empty share)
      ("alert", None)  server refused (group unsupported, or no TLS 1.3)
      ("error: ...", None)
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_client_hello(sni, groups))
            ctype, _ver, length = struct.unpack("!BHH", _recv_exact(s, 5))
            payload = _recv_exact(s, length)
            if ctype == 21:                        # alert record
                return "alert", None
            if ctype != 22 or payload[0] != 2:     # not a ServerHello
                return f"error: unexpected record {ctype}/{payload[:1].hex()}", None
            # Walk the ServerHello: type(1) len(3) version(2) random(32) sid ...
            p = 4
            p += 2
            random_ = payload[p:p + 32]; p += 32
            sid_len = payload[p]; p += 1 + sid_len
            p += 2 + 1                             # cipher_suite + compression
            ext_total = struct.unpack("!H", payload[p:p + 2])[0]; p += 2
            end = p + ext_total
            selected = None
            while p + 4 <= end:
                et, el = struct.unpack("!HH", payload[p:p + 4]); p += 4
                if et == 0x0033 and el >= 2:       # key_share: first 2 bytes = group
                    selected = struct.unpack("!H", payload[p:p + 2])[0]
                p += el
            return ("hrr" if random_ == HRR_RANDOM else "sh"), selected
    except (socket.timeout, ConnectionError, OSError) as e:
        return f"error: {e.__class__.__name__}: {e}", None


def fetch_chain(host: str, port: int, sni: Optional[str], timeout: float):
    """
    Complete a normal (unverified) TLS handshake to collect the server's
    certificate chain and negotiated protocol. Verification is deliberately
    OFF and security level 0 so we can still *see* weak/expired/self-signed
    chains - we are auditing them, not trusting them.
    Returns (list_of_x509, tls_version_string).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")      # allow RSA-1024 etc. to be observed
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            version = tls.version() or "?"
            ders: List[bytes] = []
            if hasattr(tls, "get_unverified_chain"):         # Python 3.13+
                for c in tls.get_unverified_chain() or []:
                    ders.append(c if isinstance(c, bytes)
                                else c.public_bytes(ssl._ssl.ENCODING_DER))
            if not ders:
                leaf = tls.getpeercert(binary_form=True)
                if leaf:
                    ders.append(leaf)
    if len(ders) <= 1:
        # Older Python only gives the leaf; ask the openssl CLI for the full chain.
        ders = _openssl_showcerts(host, port, sni, timeout) or ders
    return [x509.load_der_x509_certificate(d) for d in ders], version


def _openssl_showcerts(host, port, sni, timeout) -> List[bytes]:
    """Fallback: `openssl s_client -showcerts` and parse the PEM blocks."""
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-showcerts"]
    if sni:
        cmd += ["-servername", sni]
    try:
        out = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout + 5).stdout
        return [c.public_bytes(serialization.Encoding.DER)
                for c in x509.load_pem_x509_certificates(out)]
    except Exception:
        return []


def scan_tls(t: Target, timeout: float, quick: bool, ca_bundle: Optional[str]) -> List[Finding]:
    out: List[Finding] = []
    label = t.label()
    # Send SNI only for names; IP literals must not go in SNI (RFC 6066).
    try:
        ipaddress.ip_address(t.host)
        sni = None
    except ValueError:
        sni = t.host

    # ---- Step 2: certificate chain + trust anchor ---------------------------
    try:
        chain, version = fetch_chain(t.host, t.port, sni, timeout)
    except Exception as e:
        return [Finding(label, "error", "TLS handshake", "-", f"{e.__class__.__name__}: {e}",
                        "ERROR", "Host unreachable, not TLS, or blocked. Check the port and protocol.")]

    vsev = "HIGH" if version in ("TLSv1", "TLSv1.1", "SSLv3") else (
           "MEDIUM" if version == "TLSv1.2" else "INFO")
    out.append(Finding(label, "tls-version", "negotiated protocol", version, "",
                       vsev, "" if vsev == "INFO" else
                       "Enable TLS 1.3. Hybrid PQ key exchange only exists in TLS 1.3."))

    for i, cert in enumerate(chain):
        self_signed = cert.issuer == cert.subject
        role = "leaf" if i == 0 else ("root" if self_signed else "intermediate")
        alg, detail, sev, rec = classify_cert(cert, role)
        out.append(Finding(label, "tls-cert", cert_subject(cert), alg, detail, sev, rec))

    # Servers usually don't send the root. Find it in the local trust store so a
    # P-256 *root* (not only intermediates) gets flagged too.
    if chain and chain[-1].issuer != chain[-1].subject:
        anchor = find_issuer(chain[-1], load_trust_store(ca_bundle))
        if anchor is not None:
            alg, detail, sev, rec = classify_cert(anchor, "trust-anchor")
            out.append(Finding(label, "tls-cert", cert_subject(anchor), alg,
                               detail + "; from local trust store", sev, rec))
        else:
            out.append(Finding(label, "tls-cert", f"issuer {chain[-1].issuer.rfc4514_string()}",
                               "?", "trust-anchor not found in local store", "INFO",
                               "Private/internal CA? Pass its bundle with --ca-bundle to classify the root."))

    # ---- Step 3: which key-exchange groups does it accept? ------------------
    probe_ids = [0x11EC, 0x11ED, 0x001D, 0x0017, 0x0018] if quick else list(TLS_GROUPS)
    supported = []
    for gid in probe_ids:
        outcome, sel = probe_group(t.host, t.port, sni, [gid], timeout)
        if outcome in ("hrr", "sh") and sel == gid:
            supported.append(gid)
        elif outcome.startswith("error"):
            out.append(Finding(label, "tls-group", TLS_GROUPS[gid], TLS_GROUPS[gid],
                               outcome, "ERROR", ""))
    for gid in supported:
        name = TLS_GROUPS[gid]
        if gid in HYBRID_OR_PQ:
            sev, rec = "OK", ""
        elif gid == 0x6399:
            sev, rec = "LOW", "Obsolete pre-standard Kyber draft. Replace with X25519MLKEM768."
        else:
            sev, rec = "INFO", ""
        out.append(Finding(label, "tls-group", name, name, "accepted", sev, rec))

    if not any(g in HYBRID_OR_PQ for g in supported):
        out.append(Finding(label, "tls-group", "PQ hybrid key exchange", "none offered",
                           f"accepted: {', '.join(TLS_GROUPS[g] for g in supported) or 'none (no TLS 1.3?)'}",
                           "MEDIUM",
                           "No ML-KEM hybrid, so recorded traffic is exposed to harvest-now-decrypt-later. "
                           "Upgrade to OpenSSL 3.5+/BoringSSL and enable X25519MLKEM768 (see configs/)."))

    # Server's own preference: offer everything at once, see which it picks.
    if supported:
        outcome, sel = probe_group(t.host, t.port, sni, list(TLS_GROUPS), timeout)
        if sel in TLS_GROUPS:
            out.append(Finding(label, "tls-group", "server-preferred group", TLS_GROUPS[sel],
                               "chosen when all groups are offered", "INFO", ""))
    return out


# --------------------------------------------------------------------------- #
# SSH probing (banner + KEXINIT, no auth, no key exchange)
# --------------------------------------------------------------------------- #
SSH_HYBRID_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512",
                  "sntrup761x25519-sha512@openssh.com"}
SSH_WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1"}


def ssh_kexinit(host: str, port: int, timeout: float) -> Tuple[str, List[List[str]]]:
    """
    Read the server banner, send ours, read the server's first binary packet
    (SSH_MSG_KEXINIT, RFC 4253 7.1) and return (banner, name_lists).
    name_lists order: kex, host_key, enc_c2s, enc_s2c, mac_c2s, mac_s2c,
                      comp_c2s, comp_s2c, lang_c2s, lang_s2c
    """
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        f = s.makefile("rb")
        banner = ""
        for _ in range(50):                         # servers may send pre-banner lines
            line = f.readline(1024)
            if not line:
                raise ConnectionError("closed before banner")
            if line.startswith(b"SSH-"):
                banner = line.decode(errors="replace").strip()
                break
        s.sendall(f"SSH-2.0-pqc_audit_{__version__}\r\n".encode())
        plen = struct.unpack("!I", f.read(4))[0]
        if plen > 256 * 1024:
            raise ValueError("implausible SSH packet length")
        pkt = f.read(plen)
        pad = pkt[0]
        payload = pkt[1:plen - pad]
        if payload[0] != 20:                        # SSH_MSG_KEXINIT
            raise ValueError(f"expected KEXINIT, got message {payload[0]}")
        p = 1 + 16                                  # msg byte + 16-byte cookie
        lists = []
        for _ in range(10):
            n = struct.unpack("!I", payload[p:p + 4])[0]; p += 4
            lists.append(payload[p:p + n].decode(errors="replace").split(",") if n else []); p += n
        return banner, lists


def scan_ssh(t: Target, timeout: float) -> List[Finding]:
    label = t.label()
    try:
        banner, lists = ssh_kexinit(t.host, t.port, timeout)
    except Exception as e:
        return [Finding(label, "error", "SSH KEXINIT", "-", f"{e.__class__.__name__}: {e}",
                        "ERROR", "Unreachable or not SSH.")]
    kex, hostkeys = lists[0], lists[1]
    out = [Finding(label, "ssh-kex", "server banner", banner, "", "INFO", "")]

    hybrids = [k for k in kex if k in SSH_HYBRID_KEX]
    if hybrids:
        out.append(Finding(label, "ssh-kex", "PQ hybrid KEX", ", ".join(hybrids), "offered", "OK", ""))
    else:
        out.append(Finding(label, "ssh-kex", "PQ hybrid KEX", "none offered",
                           f"offered: {', '.join(kex)}", "MEDIUM",
                           "Upgrade to OpenSSH 9.9+ (mlkem768x25519-sha256) or 9.0+ (sntrup761x25519)."))
    for k in kex:
        if k in SSH_WEAK_KEX:
            out.append(Finding(label, "ssh-kex", k, k, "SHA-1 / finite-field", "HIGH",
                               "Remove from KexAlgorithms."))

    for hk in hostkeys:
        if hk in ("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com"):
            sev, rec = "MEDIUM", "Ed25519 host key: add an ecdsa-nistp384 or RSA-3072+ host key and prefer it."
        elif "nistp256" in hk:
            sev, rec = "MEDIUM", "P-256 host key: replace with ecdsa-sha2-nistp384 or RSA-3072+."
        elif "nistp384" in hk or "nistp521" in hk or hk.startswith("ssh-ed448"):
            sev, rec = "OK", ""
        elif hk == "ssh-dss":
            sev, rec = "HIGH", "DSA host key: remove."
        elif hk.startswith("rsa-sha2") or hk == "ssh-rsa":
            sev, rec = "INFO", "RSA host key; size isn't visible in KEXINIT. Check with: ssh-keyscan -t rsa HOST | ssh-keygen -lf -"
        else:
            sev, rec = "INFO", ""
        out.append(Finding(label, "ssh-hostkey", hk, hk, "host key algorithm offered", sev, rec))
    return out


# --------------------------------------------------------------------------- #
# File / config / cert-store scanning (Step 1, at rest)
# --------------------------------------------------------------------------- #
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----", re.S)
SSH_PUB_RE = re.compile(rb"(?:^|\s)((?:ssh|ecdsa|sk)-[a-z0-9@.\-]+) (AAAA[0-9A-Za-z+/=]+)")
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert", ".ca-bundle", ".p7b"}
KEY_EXT = {".key", ".pem"}
CONFIG_NAMES = re.compile(r"(sshd?_config|nginx\.conf|httpd\.conf|ssl\.conf|openssl\.cnf|.*\.conf|.*\.cnf)$")
CONFIG_DIRECTIVES = re.compile(
    r"^\s*(KexAlgorithms|HostKeyAlgorithms|HostKey|PubkeyAcceptedAlgorithms|"
    r"ssl_ecdh_curve|ssl_protocols|ssl_conf_command|SSLOpenSSLConfCmd|SSLProtocol|"
    r"Groups|Curves|MinProtocol|CipherString)\b(.*)$", re.I)
MAX_FILE = 5 * 1024 * 1024      # skip anything larger than 5 MB
SKIP_DIRS = {".git", "node_modules", "__pycache__", "proc", "sys", ".venv", "venv"}


def _scan_blob(path: str, data: bytes) -> List[Finding]:
    out: List[Finding] = []
    ext = os.path.splitext(path)[1].lower()

    # PEM blocks: certificates and keys (can be several per file, e.g. bundles)
    for m in PEM_RE.finditer(data):
        label, block = m.group(1).decode(), m.group(0)
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                cert = x509.load_pem_x509_certificate(block)
                role = "ca" if _is_ca(cert) else "leaf"
                alg, detail, sev, rec = classify_cert(cert, role)
                out.append(Finding(path, "file-cert", cert_subject(cert), alg, detail, sev, rec))
            elif label == "PUBLIC KEY":
                alg, detail, sev, rec = classify_key(serialization.load_pem_public_key(block), "key")
                out.append(Finding(path, "file-key", "public key", alg, detail, sev, rec))
            elif label == "OPENSSH PRIVATE KEY":
                k = serialization.load_ssh_private_key(block, password=None)
                alg, detail, sev, rec = classify_key(k.public_key(), "ssh private key")
                out.append(Finding(path, "file-key", "OpenSSH private key", alg, detail, sev, rec))
            elif label.endswith("PRIVATE KEY") and "ENCRYPTED" not in label:
                k = serialization.load_pem_private_key(block, password=None)
                alg, detail, sev, rec = classify_key(k.public_key(), "private key")
                out.append(Finding(path, "file-key", f"{label.title()}", alg, detail, sev, rec))
            elif "ENCRYPTED" in label or label == "DSA PRIVATE KEY":
                out.append(Finding(path, "file-key", label.title(), "?", "encrypted; type not readable",
                                   "INFO", "Check manually: openssl pkey -in FILE -noout -text"))
        except Exception as e:
            # Passphrase-protected OpenSSH keys and odd formats land here.
            out.append(Finding(path, "file-key", label.title(), "?", f"not parsed ({e.__class__.__name__})",
                               "INFO", "Possibly passphrase-protected. Check manually."))

    # DER certificates (binary .der/.cer/.crt with no PEM armour)
    if not out and ext in CERT_EXT and not data.lstrip().startswith(b"-----"):
        try:
            cert = x509.load_der_x509_certificate(data)
            alg, detail, sev, rec = classify_cert(cert, "ca" if _is_ca(cert) else "leaf")
            out.append(Finding(path, "file-cert", cert_subject(cert), alg, detail, sev, rec))
        except Exception:
            pass

    # SSH public keys: *.pub, authorized_keys, known_hosts
    base = os.path.basename(path)
    if ext == ".pub" or base in ("authorized_keys", "authorized_keys2", "known_hosts"):
        for m in SSH_PUB_RE.finditer(data):
            keytype, b64 = m.group(1).decode(), m.group(2)
            try:
                pub = serialization.load_ssh_public_key(keytype.encode() + b" " + b64)
                alg, detail, sev, rec = classify_key(pub, "ssh key")
            except Exception:
                # sk-* (FIDO) and cert types: classify by name only
                alg, detail = keytype, "ssh key"
                sev = "MEDIUM" if ("ed25519" in keytype or "nistp256" in keytype) else "INFO"
                rec = "256-bit-class SSH key. Plan replacement." if sev == "MEDIUM" else ""
            out.append(Finding(path, "file-sshkey", base, alg, detail, sev, rec))

    # Server / library configs: report the crypto-relevant directives
    if CONFIG_NAMES.match(base):
        for n, line in enumerate(data.decode(errors="replace").splitlines(), 1):
            m = CONFIG_DIRECTIVES.match(line)
            if not m:
                continue
            directive, value = m.group(1), m.group(2).strip()
            sev, rec = "INFO", ""
            low = value.lower()
            if directive.lower() == "kexalgorithms" and not any(h.split("@")[0] in low for h in SSH_HYBRID_KEX):
                sev, rec = "MEDIUM", "KexAlgorithms pins no PQ hybrid. Add mlkem768x25519-sha256 (see configs/sshd_config.snippet)."
            elif directive.lower() in ("ssl_ecdh_curve", "groups", "curves") and "mlkem" not in low:
                sev, rec = "MEDIUM", "Group list has no ML-KEM hybrid. Add X25519MLKEM768 (OpenSSL 3.5+)."
            elif directive.lower() in ("ssl_conf_command", "sslopensslconfcmd") and \
                    ("groups" in low or "curves" in low) and "mlkem" not in low:
                sev, rec = "MEDIUM", "Group list has no ML-KEM hybrid. Add X25519MLKEM768 (OpenSSL 3.5+)."
            elif directive.lower() in ("ssl_protocols", "sslprotocol") and "1.3" not in low and "all" not in low:
                sev, rec = "MEDIUM", "TLS 1.3 not enabled, so hybrid key exchange is impossible."
            elif directive.lower() == "hostkey" and ("ed25519" in low or "ecdsa" in low and "384" not in low):
                sev, rec = "INFO", "Check this host key's type (ssh-keygen -lf <file>.pub)."
            out.append(Finding(path, "config", f"line {n}: {directive} {value}"[:200],
                               directive, "", sev, rec))
    return out


def _is_ca(cert: "x509.Certificate") -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        return cert.issuer == cert.subject


def scan_paths(paths: List[str], follow_symlinks: bool = False) -> List[Finding]:
    out: List[Finding] = []
    for root_path in paths:
        if os.path.isfile(root_path):
            files = [root_path]
        else:
            files = []
            for dirpath, dirnames, filenames in os.walk(root_path, followlinks=follow_symlinks):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                files.extend(os.path.join(dirpath, f) for f in filenames)
        for fp in files:
            try:
                if os.path.islink(fp) and not follow_symlinks:
                    continue
                if os.path.getsize(fp) > MAX_FILE:
                    continue
                with open(fp, "rb") as fh:
                    data = fh.read()
            except (OSError, PermissionError):
                continue
            # Cheap pre-filter so we don't parse every binary on the box.
            base = os.path.basename(fp)
            ext = os.path.splitext(fp)[1].lower()
            if (b"-----BEGIN" in data or ext in CERT_EXT or ext == ".pub"
                    or base in ("authorized_keys", "authorized_keys2", "known_hosts")
                    or CONFIG_NAMES.match(base)):
                out.extend(_scan_blob(fp, data))
    return out


def scan_windows_store() -> List[Finding]:
    """Classify every cert in the Windows ROOT, CA and MY (personal) stores."""
    if sys.platform != "win32":
        return [Finding("windows-cert-store", "error", "-", "-", "only available on Windows", "ERROR", "")]
    out = []
    for store in ("ROOT", "CA", "MY"):
        for der, enc, _trust in ssl.enum_certificates(store):
            if enc != "x509_asn":
                continue
            try:
                cert = x509.load_der_x509_certificate(der)
                alg, detail, sev, rec = classify_cert(cert, "ca" if store != "MY" else "leaf")
                out.append(Finding(f"windows:{store}", "cert-store", cert_subject(cert), alg, detail, sev, rec))
            except Exception:
                pass
    return out


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
FIELDS = [f.name for f in Finding.__dataclass_fields__.values()]


def write_reports(findings: List[Finding], csv_path: Optional[str], json_path: Optional[str]):
    if csv_path:
        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            w.writeheader()
            for f in findings:
                w.writerow(asdict(f))
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in findings], fh, indent=2)


def print_summary(findings: List[Finding], show_all: bool):
    """Console view: everything at or above LOW (or all rows with --verbose)."""
    rows = [f for f in findings if show_all or f.severity in ("HIGH", "MEDIUM", "LOW", "ERROR")]
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    print(f"\n== pqc_audit {__version__} : " +
          "  ".join(f"{k}={v}" for k, v in counts.items() if v) + " ==\n")
    for f in rows:
        line = f"[{f.severity:<6}] {f.target}  {f.kind}  {f.item}  ->  {f.algorithm}"
        if f.detail:
            line += f"  ({f.detail})"
        print(line)
        if f.recommendation:
            print(f"          fix: {f.recommendation}")
    if not show_all:
        print("\n(OK/INFO rows hidden. Use -v to show them; CSV/JSON always contain everything.)")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _ports(s: str) -> List[int]:
    return [int(p) for p in s.split(",") if p.strip()]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="pqc_audit.py",
        description="Inventory 256-bit ECC / weak RSA / missing PQ-hybrid exposure on endpoints and files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  pqc_audit.py scan example.com github.com:443 ssh://bastion.corp:22\n"
               "  pqc_audit.py scan -i targets.csv --ports 443,8443 --ssh -o report.csv\n"
               "  cat hosts.txt | pqc_audit.py scan -i - --json report.json\n"
               "  pqc_audit.py files /etc/ssl /etc/nginx /etc/ssh ~/.ssh -o files.csv\n"
               "  pqc_audit.py files --windows-store C:\\ProgramData\\certs\n")
    sub = ap.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-o", "--csv", help="write all findings to this CSV file")
    common.add_argument("--json", help="write all findings to this JSON file")
    common.add_argument("-v", "--verbose", action="store_true", help="print OK/INFO rows too")
    common.add_argument("--fail-on", choices=["HIGH", "MEDIUM", "LOW", "never"], default="never",
                        help="exit code 2 if any finding is at/above this level (for CI/cron)")

    sp = sub.add_parser("scan", parents=[common], help="probe live TLS/SSH endpoints (steps 1-3)")
    sp.add_argument("targets", nargs="*", help="domains, IPs, host:port, URLs, ssh://host, CIDRs")
    sp.add_argument("-i", "--input", action="append", default=[],
                    help="target file (.txt or .csv); repeatable; '-' = stdin")
    sp.add_argument("--ports", type=_ports, default=[443],
                    help="ports for targets without an explicit port (default 443)")
    sp.add_argument("--ssh", action="store_true", help="also probe SSH on --ssh-ports for every host")
    sp.add_argument("--ssh-ports", type=_ports, default=[22], help="ports treated as SSH (default 22)")
    sp.add_argument("--timeout", type=float, default=6.0, help="per-connection timeout, seconds")
    sp.add_argument("--workers", type=int, default=16, help="parallel targets (default 16)")
    sp.add_argument("--quick", action="store_true", help="probe only the 5 key groups instead of all 12")
    sp.add_argument("--ca-bundle", help="extra PEM bundle (e.g. your internal root CA) for anchor lookup")
    sp.add_argument("--max-cidr-hosts", type=int, default=1024, help="safety cap per CIDR (default 1024)")

    fp = sub.add_parser("files", parents=[common], help="scan certs/keys/SSH keys/configs on disk (step 1)")
    fp.add_argument("paths", nargs="*", help="files or directories to walk")
    fp.add_argument("--windows-store", action="store_true", help="also scan Windows ROOT/CA/MY stores")
    fp.add_argument("--follow-symlinks", action="store_true")

    a = ap.parse_args(argv)
    findings: List[Finding] = []

    if a.cmd == "scan":
        raw = [(t, None, None) for t in a.targets]
        for path in a.input:
            raw.extend(read_target_file(path))
        ports = list(a.ports) + (a.ssh_ports if a.ssh else [])
        try:
            targets = build_targets(raw, ports, a.ssh_ports, a.max_cidr_hosts)
        except ValueError as e:
            ap.error(str(e))
        if not targets:
            ap.error("no targets: pass hosts on the command line and/or -i FILE")
        print(f"Scanning {len(targets)} endpoint(s) with {a.workers} workers...", file=sys.stderr)

        def run(t: Target):
            return scan_ssh(t, a.timeout) if t.proto == "ssh" else scan_tls(t, a.timeout, a.quick, a.ca_bundle)

        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
            for res in pool.map(run, targets):
                findings.extend(res)
    else:
        if not a.paths and not a.windows_store:
            ap.error("give at least one path, or --windows-store")
        findings.extend(scan_paths(a.paths, a.follow_symlinks))
        if a.windows_store:
            findings.extend(scan_windows_store())

    findings.sort(key=Finding.sort_key)
    write_reports(findings, a.csv, a.json)
    print_summary(findings, a.verbose)
    if a.csv:
        print(f"CSV  -> {a.csv}", file=sys.stderr)
    if a.json:
        print(f"JSON -> {a.json}", file=sys.stderr)

    if a.fail_on != "never":
        limit = SEVERITY_ORDER[a.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
