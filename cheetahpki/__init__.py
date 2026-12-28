from .checkCertValidity import checkCertValidity
from .createSelfSignedRootCert import (
    is_valid_email,
    createSelfSignedRootCert,
    createSelfSignedRootCertFromBytes,
)
from .createSignedCert import (
    is_valid_email,
    createSignedCert,
    createSignedCertFromBytes,
)
from .getCertInfo import (
    get_serial_number,
    get_serial_number_from_bytes,
    get_owner,
    get_owner_from_bytes,
    get_validity_end,
    get_validity_end_from_bytes,
    get_validity_start,
    get_validity_start_from_bytes,
)
from .getCertificateInfo import getCertificateInfo
from .exceptions import (
    CertificateError,
    CertificateFileNotFoundError,
    CertificateFileEmptyError,
    CertificateLoadError,
    CertificateSaveError,
    CertificateSigningError,
    InvalidCertificateError,
    CertificateDateError,
    PrivateKeyFileNotFoundError,
    PublicKeyFileNotFoundError,
    PrivateKeyLoadError,
    PublicKeyLoadError,
    InvalidKeySizeError,
    KeyPairGenerationError,
    KeySaveError,
    DirectoryCreationError,
    UnsupportedAlgorithmError,
)
from .generateKeyPair import (
    generateKeyPair,
    generateKeyPairBytes,
    generateKeyPairBytesEx,
    KeyPairResult,
)
from .fingerprint import (
    getCertificateFingerprint,
    getCertificateFingerprintFromBytes,
    getPublicKeyFingerprint,
    getPublicKeyFingerprintFromBytes,
)
from .createSignedInterCert import createSignedInterCert, createSignedInterCertFromBytes
from .generateCsr import generateCsr
from .parseCsr import parseCsr
from .generateCRL import generateCRL, CRLRevocationEntry
from .revokeCert import revokeCert
from .checkOCSP import checkOCSPStatus
from .extensions import (
    DEFAULT_EXTENSIONS_BY_PROFILE,
    NO_EXTENDED_KEY_USAGE,
    certificate_profile_kwargs,
    merge_extensions,
)
from .exceptions import OCSPCheckError  # ré-export explicite (ajout 0.0.16)
from . import pqc
from .pqc import (
    PQC_ALGORITHMS,
    PQCSigner,
    PQCError,
    PQCKeyPairResult,
    generateKeyPairPQC,
    createSignedCertPQC,
    createSignedCertHybrid,
    list_pqc_algorithms,
    resolve_pqc_algorithm,
    is_pqc_algorithm,
    load_pqc_public_key_pem,
    load_pqc_private_key_pem,
)

__version__ = "0.0.25"
VERSION = __version__.split(".")


def __getattr__(name):
    """Calculés à la première lecture : `import cheetahpki` ne doit pas charger liboqs."""
    if name in ("PQC_AVAILABLE", "PQC_BACKEND"):
        return getattr(pqc, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# ---------------------------------------------------------------------------
# Constantes publiques — algorithmes et courbes supportés
# Importables directement : from cheetahpki import SUPPORTED_ALGORITHMS
# ---------------------------------------------------------------------------
SUPPORTED_ALGORITHMS = ("RSA", "EC", "Ed25519", "Ed448")
SUPPORTED_CURVES = ("P-256", "P-384", "P-521")   # uniquement pour algorithm="EC"
SUPPORTED_SIGNATURE_HASHES = ("sha256", "sha384", "sha512")  # 0.0.15 — paramètre signature_hash des createSigned*

# Profils de certificat (0.0.22 : + xroad_sign, xroad_auth, ocsp_signing, timestamping).
SUPPORTED_CERTIFICATE_PROFILES = tuple(DEFAULT_EXTENSIONS_BY_PROFILE.keys())

# Algorithmes post-quantiques (0.0.18). Noms canoniques des schémas de signature
# exposés par le module `pqc`. Détail/métadonnées dans `PQC_ALGORITHMS`.
SUPPORTED_PQC_ALGORITHMS = tuple(PQC_ALGORITHMS.keys())

# Raisons de révocation supportées (RFC 5280 §5.3.1). Exposées pour que les
# applications Django puissent les utiliser comme choix dans leurs modèles.
SUPPORTED_REVOCATION_REASONS = (
    "unspecified",
    "key_compromise",
    "ca_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "certificate_hold",
    "privilege_withdrawn",
    "aa_compromise",
    "remove_from_crl",
)

__all__ = (
    # Génération de clés
    'generateKeyPair',
    'generateKeyPairBytes',
    'generateKeyPairBytesEx',          # nouveau 0.0.16 — KeyPairResult enrichi
    'KeyPairResult',                   # nouveau 0.0.16
    'SUPPORTED_ALGORITHMS',
    'SUPPORTED_CURVES',
    'SUPPORTED_REVOCATION_REASONS',
    'SUPPORTED_SIGNATURE_HASHES',
    'SUPPORTED_PQC_ALGORITHMS',
    'SUPPORTED_CERTIFICATE_PROFILES',  # nouveau 0.0.22
    # Création de certificats — variantes filesystem
    'createSelfSignedRootCert',
    'createSignedCert',
    'createSignedInterCert',
    # Création de certificats — variantes bytes (Vault / mémoire)
    'createSelfSignedRootCertFromBytes',
    'createSignedCertFromBytes',
    'createSignedInterCertFromBytes',
    # CSR
    'generateCsr',
    'parseCsr',
    # Info et validité
    'checkCertValidity',
    'is_valid_email',
    'get_owner',
    'get_owner_from_bytes',
    'get_serial_number',
    'get_serial_number_from_bytes',
    'get_validity_start',
    'get_validity_start_from_bytes',
    'get_validity_end',
    'get_validity_end_from_bytes',
    'getCertificateFingerprint',
    'getCertificateFingerprintFromBytes',
    'getPublicKeyFingerprint',
    'getPublicKeyFingerprintFromBytes',
    'getCertificateInfo',
    # CRL
    'generateCRL',
    'CRLRevocationEntry',
    'revokeCert',                      # nouveau 0.0.21 — wrapper révocation + re-signature CRL
    # OCSP (nouveau 0.0.16)
    'checkOCSPStatus',
    # Templates d'extensions (nouveau 0.0.16)
    'DEFAULT_EXTENSIONS_BY_PROFILE',
    'NO_EXTENDED_KEY_USAGE',           # nouveau 0.0.25 — marqueur « pas d'EKU » pour extra_extensions
    'certificate_profile_kwargs',      # nouveau 0.0.22 — profil -> key_usage/extended_key_usage/extra_extensions
    'merge_extensions',                # nouveau 0.0.22 — fusion par OID (remplacement des défauts)
    # Exceptions
    'CertificateError',
    'CertificateFileNotFoundError',
    'CertificateFileEmptyError',
    'CertificateLoadError',
    'CertificateSaveError',
    'CertificateSigningError',
    'InvalidCertificateError',
    'CertificateDateError',
    'PrivateKeyFileNotFoundError',
    'PublicKeyFileNotFoundError',
    'PrivateKeyLoadError',
    'PublicKeyLoadError',
    'InvalidKeySizeError',
    'KeyPairGenerationError',
    'KeySaveError',
    'DirectoryCreationError',
    'UnsupportedAlgorithmError',
    'OCSPCheckError',                  # nouveau 0.0.16
    # Post-quantique (nouveau 0.0.18)
    'PQC_ALGORITHMS',
    'PQC_AVAILABLE',
    'PQC_BACKEND',
    'PQCSigner',
    'PQCError',
    'PQCKeyPairResult',
    'generateKeyPairPQC',
    'createSignedCertPQC',
    'createSignedCertHybrid',
    'list_pqc_algorithms',
    'resolve_pqc_algorithm',
    'is_pqc_algorithm',
    'load_pqc_public_key_pem',
    'load_pqc_private_key_pem',
)
