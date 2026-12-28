"""Clé privée chiffrée au format PKCS8, avec un nombre de tours choisi.

Module interne. Même format que `cryptography` (RFC 8018 : PBES2, PBKDF2-HMAC-SHA256,
AES-256-CBC), donc relu par `cryptography` et OpenSSL. Seule différence : `cryptography`
fixe 2 048 tours, sans réglage possible, ce qui protège mal un mot de passe humain.
"""
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .pqc import (_PBKDF2_ITERS, _algid, _b64_pem, _der_int, _der_null, _der_octet,
                  _der_seq)

_PBES2 = "1.2.840.113549.1.5.13"
_PBKDF2 = "1.2.840.113549.1.5.12"
_HMAC_SHA256 = "1.2.840.113549.2.9"
_AES_256_CBC = "2.16.840.1.101.3.4.1.42"


def encrypt_pkcs8_pem(der: bytes, password: str) -> bytes:
    """Chiffre une clé PKCS8 en clair (`der`). Retourne « ENCRYPTED PRIVATE KEY »."""
    salt, iv = os.urandom(16), os.urandom(16)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=_PBKDF2_ITERS).derive(password.encode("utf-8"))
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    encrypted = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()

    kdf = _algid(_PBKDF2, _der_seq(
        _der_octet(salt), _der_int(_PBKDF2_ITERS), _algid(_HMAC_SHA256, _der_null())))
    cipher = _algid(_AES_256_CBC, _der_octet(iv))
    return _b64_pem("ENCRYPTED PRIVATE KEY", _der_seq(
        _algid(_PBES2, _der_seq(kdf, cipher)), _der_octet(encrypted)))
