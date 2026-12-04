"""Cryptography inventory and post-quantum readiness.

Every public-key algorithm that a large quantum computer breaks with Shor's
algorithm (RSA, elliptic-curve and finite-field Diffie-Hellman, DSA, ECDSA,
EdDSA) is inventoried, so teams can plan migration to the NIST post-quantum
standards (ML-KEM / FIPS 203, ML-DSA / FIPS 204, SLH-DSA / FIPS 205). Key
exchange matters most today because recorded traffic can be decrypted later
("harvest now, decrypt later").

Weak primitives (DES, RC4, ECB mode, short RSA keys) are reported as findings.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ..model import Finding, RuleMeta
from ..walk import CODE_LANGUAGES, SourceFile
from .base import is_comment, register, snippet, suppressed

A02 = "A02:2021 Cryptographic Failures"

PQ = register(RuleMeta("AW-PQ-001", "Quantum-vulnerable public-key cryptography", "crypto", "info", "CWE-327", A02,
                       "Plan migration to hybrid or pure post-quantum schemes (ML-KEM for key exchange, ML-DSA or SLH-DSA for signatures); prioritise key exchange protecting long-lived secrets."))  # fmt: skip
WEAK = register(RuleMeta("AW-CRY-001", "Broken or weak cipher", "crypto", "high", "CWE-327", A02,
                         "Use AES-GCM or ChaCha20-Poly1305."))  # fmt: skip
ECB = register(RuleMeta("AW-CRY-002", "ECB block cipher mode", "crypto", "medium", "CWE-327", A02,
                        "Use an authenticated mode such as GCM with a unique nonce per message."))  # fmt: skip
SHORTKEY = register(RuleMeta("AW-CRY-003", "RSA key shorter than 2048 bits", "crypto", "high", "CWE-326", A02,
                             "Use at least 3072-bit RSA, or better, elliptic-curve keys now and post-quantum schemes next."))  # fmt: skip
STATIC_IV = register(RuleMeta("AW-CRY-004", "Hard-coded IV or nonce", "crypto", "medium", "CWE-329", A02,
                              "Generate a fresh random IV/nonce for every encryption."))  # fmt: skip

FAMILIES: list[tuple[str, str, bool, re.Pattern[str]]] = [
    # (family, use, quantum_vulnerable, pattern)
    ("RSA", "encryption/signatures", True, re.compile(
        r"rsa\.generate_private_key|RSA\.generate|RSA\.import_key|KeyPairGenerator\.getInstance\(\s*\"RSA|generateKeyPair(?:Sync)?\(\s*['\"]rsa|"
        r"rsa\.GenerateKey|PKCS1v15|padding\.OAEP|RSAPublicKey|RSA_PKCS1|\"RS(?:256|384|512)\"|'RS(?:256|384|512)'|RSACryptoServiceProvider|RSA\.Create\(")),
    ("ECDSA/ECDH", "signatures/key exchange", True, re.compile(
        r"ec\.generate_private_key|ec\.SECP\d+|SECP(?:256|384|521)[KR]1|secp256k1|prime256v1|\bP-(?:256|384|521)\b|ecdsa\.GenerateKey|"
        r"elliptic\.P(?:256|384|521)|ECDH\b|ecdh\.|\"ES(?:256|384|512)\"|'ES(?:256|384|512)'|ECDsa\.Create|KeyPairGenerator\.getInstance\(\s*\"EC")),
    ("EdDSA/X25519", "signatures/key exchange", True, re.compile(r"Ed25519|Ed448|X25519|X448|ed25519\.|curve25519|nacl\.signing|nacl\.public|\"EdDSA\"")),
    ("Diffie-Hellman/DSA", "key exchange/signatures", True, re.compile(r"\bdh\.generate_parameters|DiffieHellman|createDiffieHellman|dsa\.generate_private_key|\bDSA\.generate|KeyPairGenerator\.getInstance\(\s*\"DSA")),
    ("Post-quantum (ML-KEM/ML-DSA/SLH-DSA)", "post-quantum", False, re.compile(r"(?i)ML-?KEM|Kyber\d*|ML-?DSA|Dilithium|SLH-?DSA|SPHINCS|\bliboqs\b|\boqs\.|X25519MLKEM768|X25519Kyber768")),
    ("AES", "symmetric encryption", False, re.compile(r"\bAES(?:GCM|SIV|CCM)?\b|algorithms\.AES|aes-(?:128|192|256)|createCipheriv\(\s*['\"]aes")),
    ("ChaCha20-Poly1305", "symmetric encryption", False, re.compile(r"(?i)chacha20")),
]  # fmt: skip

_WEAK = re.compile(
    r"\b(?:DES|DES3|ARC4|ARC2|Blowfish|CAST)\.new\(|algorithms\.(?:TripleDES|ARC4|Blowfish|IDEA|CAST5)\b|getInstance\(\s*\"(?:DES|DESede|RC4|RC2|Blowfish)[\"/]|createCipheriv\(\s*['\"](?:des|rc4|bf|rc2)|\b(?:des|rc4)\.NewCipher|\b(?:RC4|TripleDES|DES|RC2)\.Create\("
)  # auditwright: ignore
_ECB = re.compile(r"MODE_ECB|modes\.ECB\(|/ECB/|-ecb['\"]|aes-\d+-ecb", re.I)  # auditwright: ignore
_SHORT = re.compile(
    r"(?:key_size\s*=\s*|RSA\.generate\(\s*|modulusLength\s*:\s*|GenerateKey\([^,]*,\s*|initialize\(\s*)(512|768|1024|1536)\b"
)
_STATIC_IV = re.compile(
    r"(?i)\b(?:iv|nonce)\s*=\s*(?:b?[\"'][^\"']{8,}[\"']|bytes\(\s*\d+\s*\)|new\s+byte\[\s*\d+\s*\]|Buffer\.alloc\(\s*\d+\s*\))"
)


def analyze(files: list[SourceFile]) -> tuple[list[Finding], list[dict[str, Any]]]:
    findings: list[Finding] = []
    inventory: dict[tuple[str, str], dict[str, Any]] = {}
    for f in files:
        if f.language not in CODE_LANGUAGES:
            continue
        reported_pq: set[str] = set()
        for i, line in enumerate(f.lines(), 1):
            if len(line) > 4000 or is_comment(line, f.language):
                continue
            for family, use, vulnerable, rx in FAMILIES:
                if rx.search(line):
                    key = (family, f.rel)
                    entry = inventory.setdefault(
                        key,
                        {"family": family, "use": use, "quantum_vulnerable": vulnerable, "file": f.rel, "lines": []},
                    )
                    if len(entry["lines"]) < 20:
                        entry["lines"].append(i)
                    if vulnerable and family not in reported_pq and not suppressed(line, PQ.id):
                        reported_pq.add(family)
                        findings.append(Finding.from_rule(
                            PQ, f"{family} ({use}) will be breakable by a cryptographically relevant quantum computer.",
                            file=f.rel, line=i, snippet=snippet(line), confidence="medium",
                        ))  # fmt: skip
            for rule, rx, msg in (
                (WEAK, _WEAK, "A broken cipher is used."),
                (ECB, _ECB, "ECB mode leaks patterns in the plaintext."),
                (SHORTKEY, _SHORT, "The RSA modulus is too short to resist factoring."),
                (STATIC_IV, _STATIC_IV, "A constant IV/nonce breaks the cipher's security guarantees."),
            ):
                if rx.search(line) and not suppressed(line, rule.id):
                    findings.append(Finding.from_rule(rule, msg, file=f.rel, line=i, snippet=snippet(line),
                                                      confidence="medium"))  # fmt: skip
    return findings, sorted(inventory.values(), key=lambda e: (not e["quantum_vulnerable"], e["family"], e["file"]))


def iter_findings(files: list[SourceFile]) -> Iterator[Finding]:
    yield from analyze(files)[0]
