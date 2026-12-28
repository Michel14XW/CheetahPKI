"""
pqc.py — Algorithmes de signature post-quantique pour CheetahPKI (>= 0.0.18).

Ce module ajoute à CheetahPKI le support des schémas de signature résistants à
l'ordinateur quantique normalisés (ou en cours de normalisation) par le NIST :

  * ML-DSA  (FIPS 204, ex-CRYSTALS-Dilithium) — ML-DSA-44 / 65 / 87
  * Falcon  (FN-DSA, FIPS 206 en préparation) — Falcon-512 / Falcon-1024
  * SLH-DSA (FIPS 205, ex-SPHINCS+)           — variantes SHA2 et SHAKE

Qui fait le calcul :

  * ML-DSA : `cryptography`, déjà exigée. Rien d'autre à installer.
  * Falcon et SLH-DSA : liboqs (https://openquantumsafe.org/), par `liboqs-python`,
    qui demande la bibliothèque C liboqs. Chargée au premier usage ; rien n'est jamais
    téléchargé ni compilé par ce module.

Ce module n'écrit que l'enveloppe (DER, PEM) : aucun algorithme cryptographique n'y est
programmé. Le repli en Python des versions 0.0.18 à 0.0.25 est retiré.

Surface publique :
    PQC_ALGORITHMS          dict {nom canonique -> métadonnées}
    PQC_AVAILABLE           bool — au moins un algorithme utilisable
    PQC_BACKEND             "liboqs" (tous les algorithmes) | "cryptography" (ML-DSA
                            seulement) | "none"
    list_pqc_algorithms()   liste filtrée des algos réellement disponibles
    resolve_pqc_algorithm() normalise un alias (ex. "Dilithium3" -> "ML-DSA-65")
    is_pqc_algorithm()      True si le nom désigne un algo PQC connu
    PQCSigner               interface unifiée keygen / sign / verify
    generateKeyPairPQC()    paire de clés -> PQCKeyPairResult (PEM SPKI/PKCS#8)
    createSignedCertPQC()   certificat X.509 signé par une CA à clé PQC
    load_pqc_private_key_pem() / load_pqc_public_key_pem()

Exemple :
    from cheetahpki import generateKeyPairPQC, createSignedCertPQC, PQC_ALGORITHMS

    ca = generateKeyPairPQC("ML-DSA-65")
    leaf = generateKeyPairPQC("ML-DSA-65")
    cert_pem = createSignedCertPQC(
        subject_public_key_pem=leaf.public_key_pem,
        pseudo="alice", company="ACME", department="IT",
        city="Lomé", region="Maritime", country_code="TG",
        email="alice@acme.tg", valid_days=365,
        ca_private_key_pem=ca.private_key_pem,
        ca_subject={"common_name": "ACME Root PQC", "country_code": "TG",
                    "company": "ACME"},
        ca_algorithm="ML-DSA-65",
    )
"""

from __future__ import annotations

import ctypes.util
import datetime
import functools
import hashlib
import importlib.util
import logging
import os
import pathlib
import re
import sys
from dataclasses import dataclass, field
from typing import Optional, Tuple

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from ._keyfiles import check_password
from ._load import (CA_KEY_MISMATCH, ca_key_identifier, check_ca_key, hide_received_text,
                    load_certificate, load_private_key, load_public_key, parse_ip, reason)
from .exceptions import (
    CertificateSigningError,
    KeyPairGenerationError,
    PrivateKeyLoadError,
    PublicKeyLoadError,
    UnsupportedAlgorithmError,
)

logger = logging.getLogger(__name__)


# ═════════════════════════════════════════════════════════════════════════════
# Catalogue des algorithmes
# ═════════════════════════════════════════════════════════════════════════════
#
# Chaque entrée décrit un algorithme PQC :
#   oid          : OID X.509 du schéma de signature (dotted string)
#   type         : "lattice" (réseaux euclidiens) | "hash" (haché)
#   family       : "ML-DSA" | "Falcon" | "SLH-DSA"
#   nist_level   : niveau de sécurité NIST (1, 2, 3 ou 5)
#   fips         : norme NIST applicable
#   oqs_names    : noms du mécanisme dans liboqs. Pas les anciens noms Dilithium et
#                  SPHINCS+ : ces brouillons ne sont pas compatibles avec la norme.
#   experimental : True si l'OID n'est pas encore définitif (Falcon/FN-DSA)
#   summary      : description courte (UI)
#
# OIDs ML-DSA et SLH-DSA : arc NIST CSOR 2.16.840.1.101.3.4.3.{17..35} (FIPS 204/205).
# OIDs Falcon : arc interopérabilité OQS 1.3.9999.3.* (FN-DSA non finalisé).

PQC_ALGORITHMS: dict = {
    # ── ML-DSA (FIPS 204) ────────────────────────────────────────────────────
    "ML-DSA-44": {
        "oid": "2.16.840.1.101.3.4.3.17",
        "type": "lattice", "family": "ML-DSA", "nist_level": 2,
        "fips": "FIPS 204", "experimental": False,
        "oqs_names": ("ML-DSA-44",),
        "aliases": ("Dilithium2",),
        "summary": "ML-DSA-44 (Dilithium2) — réseaux, niveau NIST 2",
    },
    "ML-DSA-65": {
        "oid": "2.16.840.1.101.3.4.3.18",
        "type": "lattice", "family": "ML-DSA", "nist_level": 3,
        "fips": "FIPS 204", "experimental": False,
        "oqs_names": ("ML-DSA-65",),
        "aliases": ("Dilithium3",),
        "summary": "ML-DSA-65 (Dilithium3) — réseaux, niveau NIST 3 (équilibré)",
    },
    "ML-DSA-87": {
        "oid": "2.16.840.1.101.3.4.3.19",
        "type": "lattice", "family": "ML-DSA", "nist_level": 5,
        "fips": "FIPS 204", "experimental": False,
        "oqs_names": ("ML-DSA-87",),
        "aliases": ("Dilithium5",),
        "summary": "ML-DSA-87 (Dilithium5) — réseaux, niveau NIST 5 (haute sécurité)",
    },
    # ── Falcon / FN-DSA (FIPS 206, en préparation — OID OQS provisoire) ───────
    "Falcon-512": {
        "oid": "1.3.9999.3.6",
        "type": "lattice", "family": "Falcon", "nist_level": 1,
        "fips": "FIPS 206 (draft)", "experimental": True,
        "oqs_names": ("Falcon-512",),
        "aliases": ("FN-DSA-512",),
        "summary": "Falcon-512 — réseaux NTRU, signature compacte, niveau NIST 1",
    },
    "Falcon-1024": {
        "oid": "1.3.9999.3.9",
        "type": "lattice", "family": "Falcon", "nist_level": 5,
        "fips": "FIPS 206 (draft)", "experimental": True,
        "oqs_names": ("Falcon-1024",),
        "aliases": ("FN-DSA-1024",),
        "summary": "Falcon-1024 — réseaux NTRU, signature compacte, niveau NIST 5",
    },
    # ── SLH-DSA (FIPS 205, fondé sur le haché — sans état) ────────────────────
    "SLH-DSA-SHA2-128f": {
        "oid": "2.16.840.1.101.3.4.3.21",
        "type": "hash", "family": "SLH-DSA", "nist_level": 1,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHA2-128f", "SLH_DSA_PURE_SHA2_128F"),
        "aliases": ("SPHINCS+-SHA2-128f",),
        "summary": "SLH-DSA-SHA2-128f — haché, rapide, niveau NIST 1",
    },
    "SLH-DSA-SHA2-128s": {
        "oid": "2.16.840.1.101.3.4.3.20",
        "type": "hash", "family": "SLH-DSA", "nist_level": 1,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S"),
        "aliases": ("SPHINCS+-SHA2-128s",),
        "summary": "SLH-DSA-SHA2-128s — haché, signature compacte, niveau NIST 1",
    },
    "SLH-DSA-SHA2-192f": {
        "oid": "2.16.840.1.101.3.4.3.23",
        "type": "hash", "family": "SLH-DSA", "nist_level": 3,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHA2-192f", "SLH_DSA_PURE_SHA2_192F"),
        "aliases": ("SPHINCS+-SHA2-192f",),
        "summary": "SLH-DSA-SHA2-192f — haché, niveau NIST 3",
    },
    "SLH-DSA-SHA2-256f": {
        "oid": "2.16.840.1.101.3.4.3.25",
        "type": "hash", "family": "SLH-DSA", "nist_level": 5,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHA2-256f", "SLH_DSA_PURE_SHA2_256F"),
        "aliases": ("SPHINCS+-SHA2-256f",),
        "summary": "SLH-DSA-SHA2-256f — haché, niveau NIST 5",
    },
    "SLH-DSA-SHAKE-128f": {
        "oid": "2.16.840.1.101.3.4.3.27",
        "type": "hash", "family": "SLH-DSA", "nist_level": 1,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHAKE-128f", "SLH_DSA_PURE_SHAKE_128F"),
        "aliases": ("SPHINCS+-SHAKE-128f",),
        "summary": "SLH-DSA-SHAKE-128f — haché (SHAKE), niveau NIST 1",
    },
    "SLH-DSA-SHAKE-256f": {
        "oid": "2.16.840.1.101.3.4.3.31",
        "type": "hash", "family": "SLH-DSA", "nist_level": 5,
        "fips": "FIPS 205", "experimental": False,
        "oqs_names": ("SLH-DSA-SHAKE-256f", "SLH_DSA_PURE_SHAKE_256F"),
        "aliases": ("SPHINCS+-SHAKE-256f",),
        "summary": "SLH-DSA-SHAKE-256f — haché (SHAKE), niveau NIST 5",
    },
}

# Longueur en octets de la clé publique brute (FIPS 204 table 2, FIPS 205 table 2,
# spécification Falcon table 3.3).
_PUBLIC_KEY_SIZES = {
    "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592,
    "Falcon-512": 897, "Falcon-1024": 1793,
}
_SLH_DSA_PUBLIC_KEY_SIZES = {1: 32, 3: 48, 5: 64}  # par niveau NIST
for _canon, _meta in PQC_ALGORITHMS.items():
    _meta["public_key_size"] = (
        _PUBLIC_KEY_SIZES.get(_canon) or _SLH_DSA_PUBLIC_KEY_SIZES[_meta["nist_level"]])

# Avec `cryptography`, la clé secrète ML-DSA est une graine de 32 octets.
_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}
_MLDSA_SEED_SIZE = 32
# Forme développée (FIPS 204 table 2), écrite par liboqs jusqu'en 0.0.25. La graine ne
# s'en déduit pas et `cryptography` ne la lit pas : signer avec elle demande liboqs.
_MLDSA_EXPANDED_SIZES = {"ML-DSA-44": 2560, "ML-DSA-65": 4032, "ML-DSA-87": 4896}
# Clés du repli Python (0.0.18 à 0.0.25), seulement pour les reconnaître et les refuser.
_FALLBACK_ALGORITHM = "ML-DSA-65"
_FALLBACK_PUBLIC_SIZE, _FALLBACK_SECRET_SIZE = 6184, 17528
_FALLBACK_REFUSED = (
    "produite par le repli Python, retiré en 0.1.0 : elle n'est pas sûre et aucun autre "
    "logiciel ne sait la lire. Créer une nouvelle clé.")

# Index alias (insensible à la casse) -> nom canonique
_ALIAS_INDEX: dict = {}
for _canon, _meta in PQC_ALGORITHMS.items():
    _ALIAS_INDEX[_canon.lower()] = _canon
    for _al in _meta.get("aliases", ()):
        _ALIAS_INDEX[_al.lower()] = _canon


def resolve_pqc_algorithm(name: str) -> str:
    """Normalise un nom/alias d'algorithme PQC vers son nom canonique.

    >>> resolve_pqc_algorithm("Dilithium3")
    'ML-DSA-65'
    """
    if not name:
        raise UnsupportedAlgorithmError("Nom d'algorithme PQC vide.")
    canon = _ALIAS_INDEX.get(name.strip().lower())
    if canon is None:
        raise UnsupportedAlgorithmError(
            "Algorithme PQC inconnu. "
            f"Connus : {', '.join(PQC_ALGORITHMS)}"
        )
    return canon


def is_pqc_algorithm(name: str) -> bool:
    """True si `name` désigne un algorithme PQC connu (alias inclus)."""
    return bool(name) and name.strip().lower() in _ALIAS_INDEX


# ═════════════════════════════════════════════════════════════════════════════
# Qui calcule : cryptography (ML-DSA) ou liboqs (Falcon, SLH-DSA)
# ═════════════════════════════════════════════════════════════════════════════

@functools.lru_cache(maxsize=1)
def _mldsa_supported() -> bool:
    """Faux si `cryptography` est liée à un OpenSSL antérieur à la 3.5."""
    try:
        mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(_MLDSA_SEED_SIZE))
        return True
    except UnsupportedAlgorithm:
        return False


@functools.lru_cache(maxsize=1)
def _oqs():
    """Module `oqs` de liboqs-python, ou None. Cherché au premier usage, pas à l'import.

    Sans la bibliothèque C, `import oqs` la télécharge et la compile, puis arrête le
    programme (`SystemExit`) en cas d'échec : sa présence est donc vérifiée avant.
    """
    try:
        if importlib.util.find_spec("oqs") is None:
            reason = "liboqs-python n'est pas installé"
        elif not _liboqs_library_found():
            reason = ("bibliothèque C liboqs introuvable (variable OQS_INSTALL_PATH, dossier "
                      "~/_oqs ou système)")
        else:
            import oqs  # type: ignore

            logger.info("[PQC] liboqs-python détecté — backend OQS activé.")
            return oqs
    except (Exception, SystemExit) as e:
        reason = f"échec du chargement ({type(e).__name__} : {e})"
    logger.info(
        "[PQC] liboqs indisponible : %s. Falcon et SLH-DSA désactivés ; ML-DSA ne s'en "
        "sert pas.", reason)
    return None


def _liboqs_library_found() -> bool:
    """Essaie de charger la bibliothèque C aux endroits où liboqs-python la cherche."""
    # Comme liboqs-python : une variable vide désigne le dossier courant, pas ~/_oqs.
    root = os.environ.get("OQS_INSTALL_PATH", pathlib.Path.home() / "_oqs")
    root = pathlib.Path(root).absolute()
    if sys.platform == "win32":
        files = (root / "bin" / "oqs.dll", root / "bin" / "liboqs.dll")
    else:
        file = "liboqs.dylib" if sys.platform == "darwin" else "liboqs.so"
        files = (root / "lib" / file, root / "lib64" / file)
    system = (ctypes.util.find_library("liboqs"), ctypes.util.find_library("oqs"))
    for path in filter(None, (*system, *files)):
        try:
            ctypes.CDLL(str(path))
            return True
        except OSError:
            continue
    return False


def __getattr__(name: str):
    """`PQC_AVAILABLE` et `PQC_BACKEND`, calculés à la première lecture (PEP 562)."""
    if name == "PQC_AVAILABLE":
        return _mldsa_supported() or _oqs() is not None
    if name == "PQC_BACKEND":
        if _oqs() is not None:
            return "liboqs"
        return "cryptography" if _mldsa_supported() else "none"
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _oqs_mechanism_for(canonical: str) -> Optional[str]:
    """Retourne le nom de mécanisme liboqs activé pour `canonical`, ou None."""
    if _oqs() is None:
        return None
    try:
        enabled = set(_oqs().get_enabled_sig_mechanisms())
    except Exception:
        enabled = set()
    for candidate in PQC_ALGORITHMS[canonical]["oqs_names"]:
        if candidate in enabled:
            return candidate
    return None


def _backend_for(canonical: str) -> Optional[str]:
    """Qui crée les clés et signe pour cet algorithme, ou None s'il est indisponible."""
    if canonical in _MLDSA:
        return "cryptography" if _mldsa_supported() else None
    return "liboqs" if _oqs_mechanism_for(canonical) is not None else None


def list_pqc_algorithms() -> dict:
    """Liste les algorithmes PQC réellement disponibles sur ce système.

    :returns: dict {backend, signature: [...], all: [...]} où `backend` vaut
        `PQC_BACKEND`, `signature` contient les noms canoniques utilisables et `all`
        la totalité du catalogue.
    """
    return {
        "backend": __getattr__("PQC_BACKEND"),
        "signature": [c for c in PQC_ALGORITHMS if _backend_for(c) is not None],
        "all": list(PQC_ALGORITHMS),
    }


# ═════════════════════════════════════════════════════════════════════════════
# PQCSigner — interface unifiée keygen / sign / verify
# ═════════════════════════════════════════════════════════════════════════════

class PQCError(Exception):
    """Erreur générique du sous-système PQC de CheetahPKI."""


class PQCSigner:
    """Interface unifiée pour les schémas de signature post-quantique.

    `backend` vaut "cryptography" pour ML-DSA, "liboqs" pour Falcon et SLH-DSA.

    :param algorithm: nom canonique ou alias (ex. "ML-DSA-65", "Dilithium3").
    :raises UnsupportedAlgorithmError: algorithme inconnu, ou indisponible ici.
    """

    def __init__(self, algorithm: str = "ML-DSA-65"):
        self.algorithm = resolve_pqc_algorithm(algorithm)
        self.meta = PQC_ALGORITHMS[self.algorithm]
        self.backend = _backend_for(self.algorithm)
        if self.backend is None:
            raise UnsupportedAlgorithmError(
                f"{self.algorithm} indisponible : " + (
                    "`cryptography` est liée ici à un OpenSSL antérieur à la 3.5. Installer "
                    "le paquet publié sur PyPI." if self.algorithm in _MLDSA else
                    "il demande liboqs-python et la bibliothèque C liboqs (voir le README). "
                    "ML-DSA n'en a pas besoin."))

    # ── Opérations cryptographiques ──────────────────────────────────────────

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Génère (public_key_bytes, secret_key_bytes) bruts.

        Pour ML-DSA, la clé secrète est la graine de 32 octets.
        """
        if self.backend == "cryptography":
            key = _MLDSA[self.algorithm][0].generate()
            return key.public_key().public_bytes_raw(), key.private_bytes_raw()
        with _oqs().Signature(_oqs_mechanism_for(self.algorithm)) as signer:
            pub = signer.generate_keypair()
            sec = signer.export_secret_key()
            return pub, sec

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        """Signe `message` avec la clé secrète brute."""
        if self.backend == "cryptography":
            size = len(secret_key)
            if size == _MLDSA_SEED_SIZE:
                return _MLDSA[self.algorithm][0].from_seed_bytes(secret_key).sign(message)
            if self.algorithm == _FALLBACK_ALGORITHM and size == _FALLBACK_SECRET_SIZE:
                raise UnsupportedAlgorithmError(
                    f"Clé privée {self.algorithm} {_FALLBACK_REFUSED}")
            if size != _MLDSA_EXPANDED_SIZES[self.algorithm]:
                raise PrivateKeyLoadError(
                    f"Clé privée {self.algorithm} de {size} octets, au lieu de "
                    f"{_MLDSA_SEED_SIZE}.")
        mechanism = _oqs_mechanism_for(self.algorithm)
        if mechanism is None:
            raise UnsupportedAlgorithmError(
                f"Cette clé {self.algorithm} a été créée par liboqs : signer avec elle "
                "demande encore liboqs-python. Pour s'en passer, créer une nouvelle clé.")
        with _oqs().Signature(mechanism, secret_key) as signer:
            return signer.sign(message)

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """Vérifie une signature ; retourne True/False (jamais d'exception).

        Une clé publique d'une longueur anormale donne False : liboqs-python jusqu'à
        0.16.0.1 acceptait une signature falsifiée avec une clé trop courte.
        """
        try:
            _check_public_key(self.algorithm, public_key)
            if self.backend == "cryptography":
                _MLDSA[self.algorithm][1].from_public_bytes(public_key).verify(
                    signature, message)
                return True
            with _oqs().Signature(_oqs_mechanism_for(self.algorithm)) as verifier:
                return bool(verifier.verify(message, signature, public_key))
        except Exception:
            return False

    @property
    def oid(self) -> str:
        return self.meta["oid"]

    def __repr__(self) -> str:
        return f"<PQCSigner algorithm={self.algorithm} backend={self.backend}>"


# ═════════════════════════════════════════════════════════════════════════════
# Encodeur DER ASN.1 minimal (autonome, sans dépendance externe)
# ═════════════════════════════════════════════════════════════════════════════
#
# Suffisant pour produire un SubjectPublicKeyInfo, un PrivateKeyInfo (PKCS#8) et
# un Certificate X.509 (RFC 5280) signés par un schéma PQC. Toutes les fonctions
# retournent des `bytes` DER complets (tag + longueur + contenu).

def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    out = []
    while length:
        out.insert(0, length & 0xFF)
        length >>= 8
    return bytes([0x80 | len(out)]) + bytes(out)


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_seq(*items: bytes) -> bytes:
    return _der(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der(0x31, b"".join(items))


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:  # éviter une interprétation négative
        raw = b"\x00" + raw
    return _der(0x02, raw)


def _der_bitstring(data: bytes, unused: int = 0) -> bytes:
    return _der(0x03, bytes([unused]) + data)


def _der_octet(data: bytes) -> bytes:
    return _der(0x04, data)


def _der_null() -> bytes:
    return _der(0x05, b"")


def _der_bool(value: bool) -> bytes:
    return _der(0x01, b"\xff" if value else b"\x00")


def _der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    first = 40 * parts[0] + parts[1]
    body = bytearray([first])
    for n in parts[2:]:
        if n < 0x80:
            body.append(n)
            continue
        stack = []
        while n:
            stack.insert(0, n & 0x7F)
            n >>= 7
        for i in range(len(stack) - 1):
            stack[i] |= 0x80
        body.extend(stack)
    return _der(0x06, bytes(body))


def _der_utf8(text: str) -> bytes:
    return _der(0x0C, text.encode("utf-8"))


def _der_printable(text: str) -> bytes:
    return _der(0x13, text.encode("ascii"))


def _der_ia5(text: str) -> bytes:
    return _der(0x16, text.encode("ascii"))


def _der_time(dt: datetime.datetime) -> bytes:
    """UTCTime si année < 2050, sinon GeneralizedTime (RFC 5280 §4.1.2.5)."""
    dt = dt.astimezone(datetime.timezone.utc)
    if dt.year < 2050:
        return _der(0x17, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return _der(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _der_ctx(num: int, content: bytes, constructed: bool = True) -> bytes:
    """Tag contextuel [num]. constructed=True -> 0xA0+num, sinon 0x80+num."""
    tag = (0xA0 if constructed else 0x80) + num
    return _der(tag, content)


def _algid(oid: str, params: Optional[bytes] = None) -> bytes:
    """AlgorithmIdentifier. Pour les schémas PQC, le champ parameters est ABSENT."""
    body = _der_oid(oid)
    if params is not None:
        body += params
    return _der_seq(body)


# ── Minimal DER reader (pour relire un SubjectPublicKeyInfo) ──────────────────

def _read_tlv(data: bytes, offset: int = 0):
    """Lit un TLV. Retourne (tag, contenu_bytes, offset_après). Tronqué : `ValueError`."""
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        length = int.from_bytes(data[offset:offset + nbytes], "big")
        offset += nbytes
    content = data[offset:offset + length]
    if first == 0x80 or len(content) != length:
        raise ValueError("DER tronqué ou de longueur indéfinie")
    return tag, content, offset + length


def _read_only(data: bytes, *tags: int):
    """Lit le seul TLV de `data` : (tag, contenu). Autre type ou surplus : `ValueError`."""
    tag, content, after = _read_tlv(data)
    if tag not in tags or after != len(data):
        raise ValueError("DER inattendu")
    return tag, content


# ═════════════════════════════════════════════════════════════════════════════
# Encodage / décodage des clés PQC (SPKI + PKCS#8, avec chiffrement maison)
# ═════════════════════════════════════════════════════════════════════════════

_PQC_PUB_LABEL = "PUBLIC KEY"
_PQC_PRIV_LABEL = "PRIVATE KEY"
_PQC_ENC_PRIV_LABEL = "PQC ENCRYPTED PRIVATE KEY"
_STANDARD_ENC_PRIV_LABEL = "ENCRYPTED PRIVATE KEY"
# OID maison pour le conteneur chiffré (PBKDF2-SHA256 + AES-256-GCM)
_PQC_ENC_CONTAINER_OID = "1.3.6.1.4.1.99999.1.1"
# Format 2 (0.1.0) : tout ce qui précède `ciphertext` est protégé par AES-GCM. Le
# format 1, sans numéro, laissait changer le nom de l'algorithme sans le mot de passe.
_PQC_ENC_FORMAT = 2
_PBKDF2_ITERS = 600_000
# Bornes à la lecture : les clés écrites jusqu'en 0.0.24 ont 200 000 tours. Trop
# peu trahit un fichier affaibli ; trop bloquerait le programme.
_PBKDF2_MIN_ITERS = 100_000
_PBKDF2_MAX_ITERS = 5_000_000


def _b64_pem(label: str, der: bytes) -> bytes:
    import base64

    b64 = base64.b64encode(der).decode("ascii")
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))  # RFC 7468 §2
    return (
        f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"
    ).encode("ascii")


# Comme `cryptography`, accepte aussi un PEM sur une seule ligne (cas courant avec une
# variable d'environnement).
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s]*)-----END \1-----")


def _pem_to_der(pem: bytes, expected_labels) -> Tuple[str, bytes]:
    """Retourne (en-tête, contenu DER). Les erreurs ne citent rien du PEM reçu."""
    import base64

    text = pem if isinstance(pem, str) else bytes(pem).decode("ascii", "replace")
    if isinstance(expected_labels, str):
        expected_labels = (expected_labels,)
    match = _PEM.search(text)
    if match is None:
        raise ValueError("PEM mal formé, vérifier les lignes BEGIN et END et les retours "
                         "à la ligne")
    if match[1] not in expected_labels:
        raise ValueError(f"PEM d'un autre type que {' ou '.join(expected_labels)}")
    return match[1], base64.b64decode("".join(match[2].split()), validate=True)


def _check_public_key(algorithm: str, raw_public_key: bytes) -> None:
    """Refuse une clé publique qui n'a pas la longueur fixée par la norme."""
    size, expected = len(raw_public_key), PQC_ALGORITHMS[algorithm]["public_key_size"]
    if size == expected:
        return
    if algorithm == _FALLBACK_ALGORITHM and size == _FALLBACK_PUBLIC_SIZE:
        raise UnsupportedAlgorithmError(f"Clé publique {algorithm} {_FALLBACK_REFUSED}")
    raise PublicKeyLoadError(
        f"Clé publique {algorithm} de {size} octets, au lieu de {expected}.")


def _spki_der(algorithm: str, raw_public_key: bytes) -> bytes:
    """SubjectPublicKeyInfo DER pour une clé publique PQC brute."""
    oid = PQC_ALGORITHMS[algorithm]["oid"]
    return _der_seq(_algid(oid), _der_bitstring(raw_public_key))


def _pkcs8_pem(algorithm: str, raw_secret_key: bytes) -> bytes:
    """Clé privée en clair, `PRIVATE KEY` (PKCS#8).

    ML-DSA : la graine seule (RFC 9881), écrite par `cryptography`. SLH-DSA : la clé brute
    (RFC 9909). OpenSSL lit les deux. Falcon, sans norme : la clé dans un OCTET STRING.
    """
    if algorithm in _MLDSA:
        return _MLDSA[algorithm][0].from_seed_bytes(raw_secret_key).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
    meta = PQC_ALGORITHMS[algorithm]
    inner = raw_secret_key if meta["family"] == "SLH-DSA" else _der_octet(raw_secret_key)
    return _b64_pem(_PQC_PRIV_LABEL, _der_seq(
        _der_int(0), _algid(meta["oid"]), _der_octet(inner)))


def _encrypt_secret_pem(algorithm: str, raw_secret_key: bytes, password: str) -> bytes:
    """Chiffre la clé privée brute (PBKDF2-SHA256 + AES-256-GCM) au format PEM.

    Conteneur DER :
        SEQUENCE {
            OID            <_PQC_ENC_CONTAINER_OID>,
            format         INTEGER,           -- 2 ; absent dans le format 1
            algorithm      UTF8String,        -- nom canonique PQC
            iterations     INTEGER,
            salt           OCTET STRING (16),
            nonce          OCTET STRING (12),
            ciphertext     OCTET STRING       -- AES-GCM(secret) || tag
        }

    Les champs avant `ciphertext`, tels qu'encodés, sont les données associées d'AES-GCM.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes as _h

    salt = os.urandom(16)
    nonce = os.urandom(12)
    kdf = PBKDF2HMAC(algorithm=_h.SHA256(), length=32, salt=salt, iterations=_PBKDF2_ITERS)
    key = kdf.derive(password.encode("utf-8"))
    header = b"".join((
        _der_oid(_PQC_ENC_CONTAINER_OID),
        _der_int(_PQC_ENC_FORMAT),
        _der_utf8(algorithm),
        _der_int(_PBKDF2_ITERS),
        _der_octet(salt),
        _der_octet(nonce),
    ))
    ciphertext = AESGCM(key).encrypt(nonce, raw_secret_key, header)
    return _b64_pem(_PQC_ENC_PRIV_LABEL, _der_seq(header, _der_octet(ciphertext)))


def load_pqc_public_key_pem(pem: bytes) -> Tuple[str, bytes]:
    """Charge un SubjectPublicKeyInfo PQC -> (algorithme_canonique, clé_publique_brute)."""
    try:
        _, der = _pem_to_der(pem, _PQC_PUB_LABEL)
        _, spki, _ = _read_tlv(der)              # contenu du SEQUENCE racine
        _, algid, after = _read_tlv(spki)        # AlgorithmIdentifier
        _, oid_bytes, _ = _read_tlv(algid)       # OID
        tag, bitstr, _ = _read_tlv(spki, after)  # BIT STRING
        raw_pub = bitstr[1:]                     # retirer l'octet "unused bits"
        oid = _decode_oid(oid_bytes)
        algorithm = _algorithm_for_oid(oid)
        # Un surplus, un paramètre ou un nombre de bits en trop : l'encodage serait différent.
        if _spki_der(algorithm, raw_pub) != der:
            raise ValueError("encodage inattendu")
        return algorithm, raw_pub
    except Exception:
        # Motif fixe : ce peut être une clé privée mal étiquetée, l'« OID » lu en fait partie.
        failure = PublicKeyLoadError(
            "Clé publique PQC illisible : PEM mal formé, structure ou algorithme inattendu.")
    raise failure


def load_pqc_private_key_pem(pem: bytes, password: Optional[str] = None) -> Tuple[str, bytes]:
    """Charge une clé privée PQC -> (algorithme_canonique, clé_secrète_brute).

    Accepte le PKCS#8 clair (`PRIVATE KEY`), le conteneur chiffré de ce module
    (`PQC ENCRYPTED PRIVATE KEY`) et, pour ML-DSA, le PKCS#8 chiffré standard
    (`ENCRYPTED PRIVATE KEY`, graine seule).

    Pour ML-DSA, la clé brute est la graine de 32 octets, ou la forme développée pour une
    clé créée par liboqs (jusqu'en 0.0.25).
    """
    try:
        label, der = _pem_to_der(
            pem, (_PQC_PRIV_LABEL, _PQC_ENC_PRIV_LABEL, _STANDARD_ENC_PRIV_LABEL))
        failure = None
    except Exception as e:
        failure = PrivateKeyLoadError(f"Clé privée PQC illisible : {e}.")
    if failure:
        raise failure
    if label == _STANDARD_ENC_PRIV_LABEL:
        loaded = _mldsa_secret(
            load_private_key(pem, password, "Clé privée PQC", PrivateKeyLoadError))
        if loaded is None:
            raise PrivateKeyLoadError("Cette clé privée n'est pas post-quantique.")
        return loaded
    try:
        if label == _PQC_ENC_PRIV_LABEL:
            if not password:
                raise PrivateKeyLoadError("Mot de passe requis pour cette clé chiffrée.")
            return _decrypt_secret_der(der, password)
        # PKCS#8 clair
        _, body = _read_only(der, 0x30)          # contenu du SEQUENCE racine
        _, _version, after = _read_tlv(body)     # version INTEGER
        _, algid, after = _read_tlv(body, after)  # AlgorithmIdentifier
        _, oid_bytes = _read_only(algid, 0x06)   # aucun paramètre
        _, priv_octet, after = _read_tlv(body, after)  # OCTET STRING privateKey
        while after < len(body):  # attributs [0] et clé publique [1], facultatifs
            tag, _, after = _read_tlv(body, after)
            if tag not in (0xA0, 0x81):
                raise ValueError("DER inattendu")
        algorithm = _algorithm_for_oid(_decode_oid(oid_bytes))
        meta = PQC_ALGORITHMS[algorithm]
        # Clé SLH-DSA : deux fois la clé publique. Jusqu'en 0.0.25, dans un OCTET STRING.
        if meta["family"] == "SLH-DSA" and len(priv_octet) == 2 * meta["public_key_size"]:
            return algorithm, priv_octet
        if algorithm not in _MLDSA:
            return algorithm, _read_only(priv_octet, 0x04)[1]
        tag, raw_sec = _read_only(priv_octet, 0x80, 0x04, 0x30)
        if tag == 0x30:  # graine puis forme développée (OpenSSL)
            _, seed, after = _read_tlv(raw_sec)
            _, expanded = _read_only(raw_sec[after:], 0x04)
            _check_seed_matches(algorithm, seed, expanded)
            return algorithm, seed
        return algorithm, raw_sec
    except PrivateKeyLoadError:
        raise
    except UnicodeEncodeError as e:
        failure = PrivateKeyLoadError(f"Clé privée PQC illisible : {reason(e)}.")
    except Exception:
        # Motif fixe : dans une clé mal étiquetée, l'« OID » lu peut être la clé.
        failure = PrivateKeyLoadError(
            "Clé privée PQC illisible : structure ou algorithme inattendu.")
    raise failure


def _check_seed_matches(algorithm: str, seed: bytes, expanded: bytes) -> None:
    """Refuse une graine et une forme développée qui ne sont pas la même clé (RFC 9881).

    La forme développée contient le début de la clé publique et son empreinte (FIPS 204,
    `skEncode`) : les comparer à la clé publique que `cryptography` tire de la graine.
    """
    public = _MLDSA[algorithm][0].from_seed_bytes(seed).public_key().public_bytes_raw()
    if (len(expanded) != _MLDSA_EXPANDED_SIZES[algorithm] or expanded[:32] != public[:32]
            or expanded[64:128] != hashlib.shake_256(public).digest(64)):
        raise PrivateKeyLoadError(
            f"Clé privée {algorithm} refusée : sa graine et sa forme développée ne vont pas "
            "ensemble.")


def _mldsa_secret(key) -> Optional[Tuple[str, bytes]]:
    """(algorithme, graine) d'une clé ML-DSA de `cryptography`, ou None."""
    for algorithm, (private_class, _) in _MLDSA.items():
        if isinstance(key, private_class):
            return algorithm, key.private_bytes_raw()
    return None


def is_clear_mldsa_key(pem) -> bool:
    """`pem` est une clé `PRIVATE KEY` en clair, d'algorithme ML-DSA, bien formée ou non."""
    try:
        body = _read_tlv(_pem_to_der(pem, _PQC_PRIV_LABEL)[1])[1]
        algid = _read_tlv(body, _read_tlv(body)[2])[1]
        return PQC_OIDS.get(_decode_oid(_read_tlv(algid)[1])) in _MLDSA
    except Exception:
        return False


def load_mldsa_private_key(pem: bytes, password: Optional[str]):
    """Clé ML-DSA de `cryptography`, pour les fonctions qui servent aux clés classiques."""
    algorithm, raw_secret = load_pqc_private_key_pem(pem, password)
    if algorithm == _FALLBACK_ALGORITHM and len(raw_secret) == _FALLBACK_SECRET_SIZE:
        raise PrivateKeyLoadError(f"Clé privée {algorithm} {_FALLBACK_REFUSED}")
    if algorithm in _MLDSA and len(raw_secret) not in (
            _MLDSA_SEED_SIZE, _MLDSA_EXPANDED_SIZES[algorithm]):
        raise PrivateKeyLoadError(f"Clé privée {algorithm} de {len(raw_secret)} octets, au lieu "
                                  f"de {_MLDSA_SEED_SIZE}.")
    if algorithm not in _MLDSA or len(raw_secret) != _MLDSA_SEED_SIZE:
        raise PrivateKeyLoadError(
            f"Clé {algorithm} créée par liboqs : utiliser createSignedCertPQC ou "
            "createSignedCertHybrid.")
    return _MLDSA[algorithm][0].from_seed_bytes(raw_secret)


def _decrypt_secret_der(der: bytes, password: str) -> Tuple[str, bytes]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes as _h

    _, body, _ = _read_tlv(der)
    _, _oid, off = _read_tlv(body)
    tag, field_bytes, after_format = _read_tlv(body, off)
    has_format = tag == 0x02  # INTEGER ; le format 1 commence par le nom (UTF8String)
    if has_format:
        if int.from_bytes(field_bytes, "big") != _PQC_ENC_FORMAT:
            raise PrivateKeyLoadError(
                "Clé chiffrée dans un format inconnu : mettre cheetahpki à jour.")
        off = after_format
    _, alg_bytes, off = _read_tlv(body, off)
    _, iters_bytes, off = _read_tlv(body, off)
    _, salt, off = _read_tlv(body, off)
    _, nonce, off = _read_tlv(body, off)
    header = body[:off] if has_format else None
    _, ciphertext, _ = _read_tlv(body, off)
    algorithm = alg_bytes.decode("utf-8")
    iterations = int.from_bytes(iters_bytes, "big")
    if not _PBKDF2_MIN_ITERS <= iterations <= _PBKDF2_MAX_ITERS:
        raise PrivateKeyLoadError(
            f"Clé refusée : nombre de tours PBKDF2 hors limites (attendu entre "
            f"{_PBKDF2_MIN_ITERS} et {_PBKDF2_MAX_ITERS})."
        )
    kdf = PBKDF2HMAC(algorithm=_h.SHA256(), length=32, salt=salt, iterations=iterations)
    key = kdf.derive(password.encode("utf-8"))
    try:
        raw_secret = AESGCM(key).decrypt(nonce, ciphertext, header)
    except Exception:
        raise PrivateKeyLoadError("Mot de passe incorrect ou clé abîmée.")
    return resolve_pqc_algorithm(algorithm), raw_secret


def _decode_oid(oid_bytes: bytes) -> str:
    first = oid_bytes[0]
    parts = [first // 40, first % 40]
    value = 0
    for b in oid_bytes[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


PQC_OIDS = {meta["oid"]: name for name, meta in PQC_ALGORITHMS.items()}


def _algorithm_for_oid(oid: str) -> str:
    try:
        return PQC_OIDS[oid]
    except KeyError:
        raise UnsupportedAlgorithmError(f"OID PQC inconnu : {oid}")


# ═════════════════════════════════════════════════════════════════════════════
# generateKeyPairPQC
# ═════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class PQCKeyPairResult:
    """Résultat d'une génération de paire de clés post-quantique.

    Champs alignés sur `cheetahpki.KeyPairResult` (classique) pour faciliter
    l'intégration côté Django (modèle KeyPair de vXtend-PKI). Les clés privées
    n'apparaissent pas dans `repr()`, pour ne pas finir dans un journal.

    Attributes:
        private_key_pem (bytes): PKCS#8 PEM (ou conteneur chiffré si mot de passe).
        public_key_pem (bytes): SubjectPublicKeyInfo PEM.
        key_algorithm (str): nom canonique ("ML-DSA-65", "Falcon-512", ...).
        key_size_or_curve (str): identique à key_algorithm (pas de notion de taille).
        is_password_protected (bool): True si la clé privée est chiffrée.
        fingerprint_sha256 (str): empreinte SHA-256 de la clé publique brute (hex ":").
        backend (str): "cryptography" (ML-DSA) ou "liboqs" (Falcon, SLH-DSA).
        is_experimental (bool): True si la norme n'est pas définitive (Falcon).
        raw_public_key (bytes): clé publique brute.
        raw_secret_key (bytes): clé secrète brute, à ne jamais enregistrer en clair.
            Pour ML-DSA : la graine de 32 octets.
    """

    private_key_pem: bytes = field(repr=False)
    public_key_pem: bytes
    key_algorithm: str
    key_size_or_curve: str
    is_password_protected: bool
    fingerprint_sha256: str
    backend: str
    is_experimental: bool
    raw_public_key: bytes
    raw_secret_key: bytes = field(repr=False)


def generateKeyPairPQC(
    algorithm: str = "ML-DSA-65",
    private_key_password: Optional[str] = None,
) -> PQCKeyPairResult:
    """Génère une paire de clés post-quantique **en mémoire**.

    Args:
        algorithm: nom canonique ou alias (ex. "ML-DSA-65", "Dilithium3",
            "Falcon-512", "SLH-DSA-SHA2-128f").
        private_key_password: mot de passe optionnel — chiffre la clé privée
            (PBKDF2-SHA256 + AES-256-GCM, conteneur PEM `PQC ENCRYPTED PRIVATE KEY`).

    Returns:
        PQCKeyPairResult.

    Raises:
        UnsupportedAlgorithmError: algorithme inconnu ou indisponible ici.
        KeyPairGenerationError: échec de la génération.
    """
    canonical = resolve_pqc_algorithm(algorithm)
    check_password(private_key_password)

    signer = PQCSigner(canonical)
    try:
        raw_pub, raw_sec = signer.generate_keypair()
    except UnsupportedAlgorithmError:
        raise
    except Exception as e:
        raise KeyPairGenerationError(f"Échec de génération PQC ({canonical}) : {e}")

    public_key_pem = _b64_pem(_PQC_PUB_LABEL, _spki_der(canonical, raw_pub))

    if private_key_password:
        private_key_pem = _encrypt_secret_pem(canonical, raw_sec, private_key_password)
        is_protected = True
    else:
        private_key_pem = _pkcs8_pem(canonical, raw_sec)
        is_protected = False

    fp = ":".join(f"{b:02X}" for b in hashlib.sha256(raw_pub).digest())

    return PQCKeyPairResult(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        key_algorithm=canonical,
        key_size_or_curve=canonical,
        is_password_protected=is_protected,
        fingerprint_sha256=fp,
        backend=signer.backend,
        is_experimental=signer.meta["experimental"],
        raw_public_key=raw_pub,
        raw_secret_key=raw_sec,
    )


# ═════════════════════════════════════════════════════════════════════════════
# createSignedCertPQC — certificat X.509 signé par une CA à clé PQC
# ═════════════════════════════════════════════════════════════════════════════

_RDN_OIDS = {
    "country_code": "2.5.4.6",          # C  (PrintableString)
    "region": "2.5.4.8",                # ST
    "city": "2.5.4.7",                  # L
    "company": "2.5.4.10",              # O
    "department": "2.5.4.11",           # OU
    "common_name": "2.5.4.3",           # CN
    "email": "1.2.840.113549.1.9.1",    # emailAddress (IA5String)
}


def is_valid_email(email: str) -> bool:
    return bool(email and re.match(r"[^@]+@[^@]+\.[^@]+", email))


def _name_der(fields: dict) -> bytes:
    """Encode un X.501 Name (RDNSequence) depuis un dict de composants.

    L'e-mail n'est volontairement PAS encodé dans le DN (déprécié RFC 5280
    §4.1.2.6 — il appartient au SubjectAltName `rfc822Name`). Les composants
    vides sont ignorés. Le pays n'est inclus que s'il fait 2 caractères.
    """
    rdns = []
    order = ["country_code", "region", "city", "company", "department",
             "common_name"]
    for key in order:
        value = fields.get(key)
        if not value:
            continue
        if key == "country_code":
            value = str(value).strip().upper()
            if len(value) != 2:
                continue
        oid = _RDN_OIDS[key]
        if key == "country_code":
            val = _der_printable(value)
        else:
            val = _der_utf8(value)
        rdns.append(_der_set(_der_seq(_der_oid(oid), val)))
    return _der_seq(*rdns)


def _san_der(email, alt_names, ip_addresses) -> bytes:
    """SubjectAltName (GeneralNames) : rfc822Name [1], dNSName [2], iPAddress [7]."""
    names = []
    if email:
        names.append(_der_ctx(1, email.encode("ascii"), constructed=False))
    for dns in alt_names or []:
        names.append(_der_ctx(2, dns.encode("ascii"), constructed=False))
    for ip in ip_addresses or []:
        packed = parse_ip(ip).packed
        names.append(_der_ctx(7, packed, constructed=False))
    return _der_seq(*names)


def _key_usage_der(*, key_cert_sign=False, crl_sign=False,
                   digital_signature=True, key_encipherment=False) -> bytes:
    """KeyUsage BIT STRING (RFC 5280 §4.2.1.3)."""
    # bit 0 digitalSignature ... bit 5 keyCertSign, bit 6 cRLSign
    bits = [0] * 9
    bits[0] = int(digital_signature)
    bits[2] = int(key_encipherment)
    bits[5] = int(key_cert_sign)
    bits[6] = int(crl_sign)
    # tronquer les zéros de poids faible
    last = max((i for i, b in enumerate(bits) if b), default=0)
    used = bits[:last + 1]
    byte = 0
    for i, b in enumerate(used):
        byte |= b << (7 - i)
    unused = 8 - len(used) if len(used) <= 8 else 0
    return _der_bitstring(bytes([byte]), unused if 0 <= unused < 8 else 0)


def _extension_der(oid: str, critical: bool, value_der: bytes) -> bytes:
    body = _der_oid(oid)
    if critical:
        body += _der_bool(True)
    body += _der_octet(value_der)
    return _der_seq(body)


def spki_from_any_pem(public_key_pem: bytes) -> bytes:
    """Retourne le SubjectPublicKeyInfo DER à partir d'un PEM PQC ou classique.

    - PEM PQC -> longueur de la clé vérifiée, puis encodé à nouveau.
    - PEM classique (RSA/EC/Ed*) -> sérialisé via `cryptography`.
    """
    try:
        algorithm, raw_public_key = load_pqc_public_key_pem(public_key_pem)
    except PublicKeyLoadError:
        algorithm = None  # pas une clé post-quantique
    if algorithm is not None:
        _check_public_key(algorithm, raw_public_key)
        return _spki_der(algorithm, raw_public_key)
    # Clé classique, par cryptography
    pub = load_public_key(public_key_pem, "Clé publique")
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _ski_from_spki(spki_der: bytes) -> bytes:
    """SubjectKeyIdentifier = SHA-1 du subjectPublicKey BIT STRING (RFC 5280)."""
    _, spki, _ = _read_tlv(spki_der)
    _, _algid, after = _read_tlv(spki)
    _, bitstr, _ = _read_tlv(spki, after)
    raw_pub = bitstr[1:]  # sans l'octet unused-bits
    return hashlib.sha1(raw_pub).digest()


def _ext_tuple(oid: str, critical: bool, value_der: bytes) -> tuple:
    """Extension « à encoder » : (oid pointé, critique, valeur DER)."""
    return (oid, critical, value_der)


def _apply_der_overrides(extensions: list, overrides: list) -> list:
    """Fusion par OID des surcharges `cryptography` dans la liste DER (0.0.22)."""
    from .extensions import is_eku_removal

    merged = list(extensions)
    for ext, critical in overrides:
        oid = ext.oid.dotted_string
        value = None if is_eku_removal(ext) else ext.public_bytes()
        idx = next((i for i, (o, _c, _v) in enumerate(merged) if o == oid), None)
        if idx is None:
            merged.append((oid, bool(critical), value))
        else:
            merged[idx] = (oid, bool(critical), value)
    # value None = extension retirée (pas d'EKU)
    return [t for t in merged if t[2] is not None]


def _subject_extensions_der(
    subject_spki: bytes,
    ca_ski: Optional[bytes],
    *,
    is_ca: bool,
    path_length: Optional[int],
    email: Optional[str],
    alt_names: Optional[list],
    ip_addresses: Optional[list],
    ocsp_url: Optional[str],
    ca_issuers_url: Optional[str],
    crl_url: Optional[str],
    overrides: Optional[list] = None,
) -> bytes:
    """Construit le bloc Extensions ([3] EXPLICIT) commun aux certificats émis
    par le moteur DER (sujet PQC). Extensions RFC 5280 : BasicConstraints,
    KeyUsage, EKU (end-entity), SAN, SKI, AKI, AIA, CRLDP.

    ``overrides`` (0.0.22) : liste ``[(x509.ExtensionType, critical)]`` fusionnée
    **par OID** (remplacement, ou ajout si OID nouveau) ;
    ``NO_EXTENDED_KEY_USAGE`` retire l'EKU. Les valeurs sont encodées en DER
    via ``ExtensionType.public_bytes()`` de `cryptography`.
    """
    extensions = []

    # BasicConstraints (critique)
    if is_ca:
        bc_body = _der_bool(True)
        if path_length is not None:
            bc_body += _der_int(path_length)
        bc = _der_seq(bc_body)
    else:
        bc = _der_seq()  # cA = FALSE par défaut
    extensions.append(_ext_tuple("2.5.29.19", True, bc))

    # KeyUsage (critique)
    if is_ca:
        ku = _key_usage_der(digital_signature=True, key_cert_sign=True, crl_sign=True)
    else:
        ku = _key_usage_der(digital_signature=True, key_encipherment=False)
    extensions.append(_ext_tuple("2.5.29.15", True, ku))

    # ExtendedKeyUsage (serverAuth + clientAuth) — end-entity uniquement
    if not is_ca:
        eku = _der_seq(_der_oid("1.3.6.1.5.5.7.3.1"), _der_oid("1.3.6.1.5.5.7.3.2"))
        extensions.append(_ext_tuple("2.5.29.37", False, eku))

    # SubjectAltName
    san = _san_der(email, alt_names, ip_addresses)
    if len(san) > 2:  # pas seulement un SEQUENCE vide
        extensions.append(_ext_tuple("2.5.29.17", False, san))

    # SubjectKeyIdentifier
    extensions.append(_ext_tuple("2.5.29.14", False, _der_octet(_ski_from_spki(subject_spki))))

    # AuthorityKeyIdentifier
    if ca_ski is not None:
        extensions.append(
            _ext_tuple("2.5.29.35", False, _der_seq(_der_ctx(0, ca_ski, constructed=False)))
        )

    # AuthorityInfoAccess (OCSP / CA Issuers)
    aia_items = []
    if ocsp_url:
        aia_items.append(_der_seq(_der_oid("1.3.6.1.5.5.7.48.1"),
                                  _der_ctx(6, ocsp_url.encode("ascii"), constructed=False)))
    if ca_issuers_url:
        aia_items.append(_der_seq(_der_oid("1.3.6.1.5.5.7.48.2"),
                                  _der_ctx(6, ca_issuers_url.encode("ascii"), constructed=False)))
    if aia_items:
        extensions.append(_ext_tuple("1.3.6.1.5.5.7.1.1", False, _der_seq(*aia_items)))

    # CRLDistributionPoints
    if crl_url:
        gn = _der_ctx(6, crl_url.encode("ascii"), constructed=False)
        full_name = _der_ctx(0, gn)
        dist_point = _der_ctx(0, full_name)
        extensions.append(_ext_tuple("2.5.29.31", False, _der_seq(_der_seq(dist_point))))

    if overrides:
        extensions = _apply_der_overrides(extensions, overrides)

    return _der_ctx(3, _der_seq(*(_extension_der(o, c, v) for o, c, v in extensions)))


# OID des algorithmes de signature classiques (RFC 5280 §A.2, RFC 8410).
_RSA_SIG_OID = {
    "sha256": "1.2.840.113549.1.1.11",
    "sha384": "1.2.840.113549.1.1.12",
    "sha512": "1.2.840.113549.1.1.13",
}
_ECDSA_SIG_OID = {
    "sha256": "1.2.840.10045.4.3.2",
    "sha384": "1.2.840.10045.4.3.3",
    "sha512": "1.2.840.10045.4.3.4",
}
_ED25519_OID = "1.3.101.112"
_ED448_OID = "1.3.101.113"


def spki_of_certificate(certificate) -> bytes:
    """Clé publique d'un certificat (SPKI DER), même d'un type que `cryptography` ne lit pas."""
    tbs, after = _read_tlv(certificate.tbs_certificate_bytes)[1], 0
    if tbs[0] == 0xA0:  # version
        after = _read_tlv(tbs)[2]
    for _ in range(5):  # numéro, algorithme, émetteur, dates, sujet
        after = _read_tlv(tbs, after)[2]
    return tbs[after:_read_tlv(tbs, after)[2]]


def _check_ca_signature(signer: PQCSigner, tbs: bytes, signature: bytes, ca_spki: bytes) -> None:
    """Refuse une signature que la clé publique de la CA ne vérifie pas.

    Vérifier plutôt que comparer : la clé publique ne se tire pas d'une clé privée Falcon.
    """
    try:
        algorithm, public_key = load_pqc_public_key_pem(_b64_pem(_PQC_PUB_LABEL, ca_spki))
        same = algorithm == signer.algorithm and signer.verify(tbs, signature, public_key)
    except PublicKeyLoadError:  # clé classique
        same = False
    if not same:
        raise CertificateSigningError(CA_KEY_MISMATCH)


def _ca_signer_and_algid(ca_private_key_pem, ca_key_password, signature_hash, ca_cert):
    """Résout la clé privée de la CA (PQC ou classique) en un signataire du TBS.

    :returns: tuple (sign_callable(tbs)->bytes, algid_der, ca_algo_label).
    """
    # 1) Clé PQC ? Une clé « ENCRYPTED PRIVATE KEY » peut aussi être classique : la
    # déchiffrer une seule fois, c'est lent.
    key = None
    try:
        _pem_to_der(ca_private_key_pem, _STANDARD_ENC_PRIV_LABEL)
        standard = True
    except Exception:
        standard = False
    if standard:
        key = load_private_key(ca_private_key_pem, ca_key_password, "Clé privée de la CA")
        loaded = _mldsa_secret(key)
    else:
        try:
            loaded = load_pqc_private_key_pem(ca_private_key_pem, ca_key_password)
        except PrivateKeyLoadError:
            loaded = None  # pas une clé PQC → on tente le chargement classique
    if loaded is not None:
        alg, raw_secret = loaded
        signer = PQCSigner(alg)

        def sign(tbs):
            signature = signer.sign(tbs, raw_secret)
            _check_ca_signature(signer, tbs, signature, spki_of_certificate(ca_cert))
            return signature
        return sign, _algid(signer.oid), alg

    # 2) Clé classique via cryptography
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey

    if key is None:
        key = load_private_key(ca_private_key_pem, ca_key_password, "Clé privée de la CA")
    check_ca_key(ca_cert, key)
    h = (signature_hash or "sha256").strip().lower()
    hash_obj = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(),
                "sha512": hashes.SHA512()}.get(h, hashes.SHA256())

    if isinstance(key, rsa.RSAPrivateKey):
        oid = _RSA_SIG_OID.get(h, _RSA_SIG_OID["sha256"])
        # RSA : le champ parameters de l'AlgorithmIdentifier DOIT être NULL.
        algid = _algid(oid, params=_der_null())
        return (lambda tbs: key.sign(tbs, padding.PKCS1v15(), hash_obj)), algid, "RSA"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        oid = _ECDSA_SIG_OID.get(h, _ECDSA_SIG_OID["sha256"])
        return (lambda tbs: key.sign(tbs, ec.ECDSA(hash_obj))), _algid(oid), "EC"
    if isinstance(key, Ed25519PrivateKey):
        return (lambda tbs: key.sign(tbs)), _algid(_ED25519_OID), "Ed25519"
    if isinstance(key, Ed448PrivateKey):
        return (lambda tbs: key.sign(tbs)), _algid(_ED448_OID), "Ed448"
    raise UnsupportedAlgorithmError(
        "Type de clé CA non supporté pour la signature (attendu RSA/EC/Ed25519/Ed448/PQC)."
    )


@hide_received_text
def createSignedCertHybrid(
    subject_public_key_pem: bytes,
    pseudo: str,
    company: str,
    department: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    ca_private_key_pem: bytes,
    ca_cert_pem: bytes,
    ca_key_password: Optional[str] = None,
    alt_names: Optional[list] = None,
    ip_addresses: Optional[list] = None,
    ocsp_url: Optional[str] = None,
    ca_issuers_url: Optional[str] = None,
    crl_url: Optional[str] = None,
    signature_hash: Optional[str] = None,
    is_ca: bool = False,
    path_length: Optional[int] = None,
    serial_number: Optional[int] = None,
    extra_extensions: Optional[list] = None,
    key_usage=None,
    extended_key_usage: Optional[list] = None,
    subject=None,
) -> bytes:
    """Émet un certificat X.509 dont le **sujet** porte une clé post-quantique
    (ML-DSA / Falcon / SLH-DSA), signé par une CA dont la clé peut être
    **classique** (RSA / EC / Ed25519 / Ed448) **ou** PQC.

    `cryptography` ne connaît ni Falcon ni SLH-DSA : pour tous les algorithmes, le
    TBSCertificate est encodé ici en DER puis signé avec la clé de la CA (algorithme de
    signature = celui de la CA, la clé du sujet restant indépendante — RFC 5280).
    L'`issuer` et l'AuthorityKeyIdentifier sont dérivés de `ca_cert_pem`.

    Pour un sujet classique signé par une CA classique, utiliser plutôt
    `createSignedCertFromBytes` (chemin cryptography natif).

    Paramètres 0.0.22 (mêmes sémantiques que `createSignedCertFromBytes`) :
    ``key_usage`` (``x509.KeyUsage``, critique), ``extended_key_usage`` (liste
    d'OID ; ``[]`` = pas d'EKU), ``extra_extensions`` (fusion par OID) et
    ``subject`` (``x509.Name`` repris tel quel, ex. ``csr.subject``).

    La longueur de la clé post-quantique du sujet est vérifiée (`PublicKeyLoadError`).
    """
    from cryptography import x509

    if subject is not None and not isinstance(subject, x509.Name):
        raise TypeError("subject doit être un cryptography.x509.Name.")
    if subject is None and (not pseudo or not company):
        raise ValueError("Les champs 'pseudo' et 'company' sont obligatoires.")
    # L'e-mail est optionnel (0.0.20) : validé seulement s'il est fourni.
    if email and not is_valid_email(email):
        raise ValueError("Adresse email invalide.")
    if valid_days <= 0:
        raise ValueError("La durée de validité doit être positive.")

    from .extensions import build_override_extensions
    overrides = build_override_extensions(
        key_usage=key_usage,
        extended_key_usage=extended_key_usage,
        extra_extensions=extra_extensions,
    )

    ca_cert = load_certificate(ca_cert_pem, "Certificat de la CA")
    issuer_name = ca_cert.subject.public_bytes()  # Name DER de l'émetteur

    # Le SKI du certificat de la CA ; à défaut, calculé depuis sa clé publique.
    ca_ski = ca_key_identifier(ca_cert) or _ski_from_spki(spki_of_certificate(ca_cert))

    subject_spki = spki_from_any_pem(subject_public_key_pem)
    serial = serial_number if serial_number is not None else int.from_bytes(os.urandom(8), "big") | 1
    valid_from = datetime.datetime.now(datetime.timezone.utc)
    valid_to = valid_from + datetime.timedelta(days=valid_days)

    if subject is not None:
        subject_name = subject.public_bytes()  # DN repris tel quel (CSR)
    else:
        subject_name = _name_der({
            "country_code": country_code, "region": region, "city": city,
            "company": company, "department": department,
            "common_name": pseudo, "email": email,
        })
    extensions_der = _subject_extensions_der(
        subject_spki, ca_ski, is_ca=is_ca, path_length=path_length, email=email,
        alt_names=alt_names, ip_addresses=ip_addresses, ocsp_url=ocsp_url,
        ca_issuers_url=ca_issuers_url, crl_url=crl_url,
        overrides=overrides,
    )

    sign_callable, sig_algid, _ca_label = _ca_signer_and_algid(
        ca_private_key_pem, ca_key_password, signature_hash, ca_cert)

    tbs = _der_seq(
        _der_ctx(0, _der_int(2)),
        _der_int(serial),
        sig_algid,
        issuer_name,
        _der_seq(_der_time(valid_from), _der_time(valid_to)),
        subject_name,
        subject_spki,
        extensions_der,
    )
    try:
        signature = sign_callable(tbs)
    except (CertificateSigningError, UnsupportedAlgorithmError):
        raise
    except Exception as e:
        raise CertificateSigningError(f"Échec de la signature du certificat hybride : {e}")

    certificate = _der_seq(tbs, sig_algid, _der_bitstring(signature))
    return _b64_pem("CERTIFICATE", certificate)


@hide_received_text
def createSignedCertPQC(
    subject_public_key_pem: bytes,
    pseudo: str,
    company: str,
    department: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    ca_private_key_pem: bytes,
    ca_subject: dict,
    ca_algorithm: str = "ML-DSA-65",
    ca_key_password: Optional[str] = None,
    ca_public_key_pem: Optional[bytes] = None,
    alt_names: Optional[list] = None,
    ip_addresses: Optional[list] = None,
    ocsp_url: Optional[str] = None,
    ca_issuers_url: Optional[str] = None,
    crl_url: Optional[str] = None,
    is_ca: bool = False,
    path_length: Optional[int] = None,
    serial_number: Optional[int] = None,
) -> bytes:
    """Crée un certificat X.509 (RFC 5280) signé par une CA dont la clé est PQC.

    Le TBSCertificate est encodé en DER par ce module puis signé via `PQCSigner`
    (OID de signature dans le catalogue PQC_ALGORITHMS).

    Args:
        subject_public_key_pem: clé publique du sujet (PEM PQC ou classique).
        pseudo..email: composants du sujet (CN = pseudo).
        valid_days: durée de validité.
        ca_private_key_pem: clé privée PQC de la CA (générée par generateKeyPairPQC).
        ca_subject: dict des composants du nom de la CA (issuer). Clés acceptées :
            common_name, company, department, city, region, country_code, email.
        ca_algorithm: algorithme de la clé CA (canonique ou alias). `ValueError`
            si la clé fournie est d'un autre algorithme.
        ca_key_password: mot de passe de la clé CA si chiffrée.
        ca_public_key_pem: clé publique de la CA (pour l'AuthorityKeyIdentifier, calculé
            comme le font les CA de ce paquet). CA créée par un autre logiciel : utiliser
            `createSignedCertHybrid`, qui lit l'identifiant dans son certificat.
        is_ca / path_length: pour émettre un certificat intermédiaire.
        serial_number: numéro de série (aléatoire 64 bits si absent).

    Returns:
        bytes — certificat au format PEM.
    """
    if not pseudo or not company:
        raise ValueError("Les champs 'pseudo' et 'company' sont obligatoires.")
    # L'e-mail est optionnel (0.0.20) : validé seulement s'il est fourni.
    if email and not is_valid_email(email):
        raise ValueError("Adresse email invalide.")
    if valid_days <= 0:
        raise ValueError("La durée de validité doit être positive.")

    ca_alg = resolve_pqc_algorithm(ca_algorithm)
    ca_oid = PQC_ALGORITHMS[ca_alg]["oid"]
    signer = PQCSigner(ca_alg)

    # Clé privée CA
    alg_loaded, ca_secret = load_pqc_private_key_pem(ca_private_key_pem, ca_key_password)
    if alg_loaded != ca_alg:
        raise ValueError(
            f"La clé de la CA est une clé {alg_loaded}, mais ca_algorithm vaut {ca_alg}."
        )

    # SPKI du sujet + de la CA
    subject_spki = spki_from_any_pem(subject_public_key_pem)
    ca_spki = spki_from_any_pem(ca_public_key_pem) if ca_public_key_pem else None

    # ── Champs du TBSCertificate ─────────────────────────────────────────────
    serial = serial_number if serial_number is not None else int.from_bytes(os.urandom(8), "big") | 1
    valid_from = datetime.datetime.now(datetime.timezone.utc)
    valid_to = valid_from + datetime.timedelta(days=valid_days)

    subject_name = _name_der({
        "country_code": country_code, "region": region, "city": city,
        "company": company, "department": department,
        "common_name": pseudo, "email": email,
    })
    issuer_name = _name_der(ca_subject)

    # ── Extensions (bloc partagé avec createSignedCertHybrid) ─────────────────
    ca_ski = _ski_from_spki(ca_spki) if ca_spki is not None else None
    extensions_der = _subject_extensions_der(
        subject_spki, ca_ski, is_ca=is_ca, path_length=path_length, email=email,
        alt_names=alt_names, ip_addresses=ip_addresses, ocsp_url=ocsp_url,
        ca_issuers_url=ca_issuers_url, crl_url=crl_url,
    )

    # ── TBSCertificate ───────────────────────────────────────────────────────
    tbs = _der_seq(
        _der_ctx(0, _der_int(2)),                # version [0] v3 (=2)
        _der_int(serial),
        _algid(ca_oid),                          # signature AlgorithmIdentifier
        issuer_name,
        _der_seq(_der_time(valid_from), _der_time(valid_to)),
        subject_name,
        subject_spki,
        extensions_der,
    )

    # ── Signature PQC sur le TBS DER ─────────────────────────────────────────
    try:
        signature = signer.sign(tbs, ca_secret)
    except UnsupportedAlgorithmError:
        raise
    except Exception as e:
        raise CertificateSigningError(f"Échec de la signature PQC ({ca_alg}) : {e}")
    if ca_spki is not None:
        _check_ca_signature(signer, tbs, signature, ca_spki)

    certificate = _der_seq(
        tbs,
        _algid(ca_oid),
        _der_bitstring(signature),
    )
    return _b64_pem("CERTIFICATE", certificate)
