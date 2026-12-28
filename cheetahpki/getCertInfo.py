from cryptography import x509

from ._load import load_certificate, read_file


def _load_cert(cert_pem: bytes):
    return load_certificate(cert_pem, "Certificat")


def _read_path(cert_pem_path: str) -> bytes:
    return read_file(cert_pem_path, "Certificat")


# ---------------------------------------------------------------------------
# Variantes bytes (pas d'accès filesystem) — à privilégier avec Vault
# ---------------------------------------------------------------------------

def get_owner_from_bytes(cert_pem: bytes) -> str:
    """Retourne le CN (Common Name) d'un certificat PEM reçu en mémoire, `""` s'il n'en a pas."""
    names = _load_cert(cert_pem).subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return names[0].value if names else ""


def get_serial_number_from_bytes(cert_pem: bytes) -> int:
    """Retourne le numéro de série d'un certificat PEM reçu en mémoire."""
    return _load_cert(cert_pem).serial_number


def get_validity_end_from_bytes(cert_pem: bytes):
    """Retourne la date de fin de validité (datetime UTC) d'un certificat PEM en mémoire."""
    return _load_cert(cert_pem).not_valid_after_utc


def get_validity_start_from_bytes(cert_pem: bytes):
    """Retourne la date de début de validité (datetime UTC) d'un certificat PEM en mémoire."""
    return _load_cert(cert_pem).not_valid_before_utc


# ---------------------------------------------------------------------------
# Variantes legacy basées sur un chemin — conservées pour compat.
# ---------------------------------------------------------------------------

def get_owner(cert_pem_path: str) -> str:
    """Prend un chemin PEM et retourne le Common Name du sujet, `""` s'il n'en a pas."""
    return get_owner_from_bytes(_read_path(cert_pem_path))


def get_serial_number(cert_pem_path: str) -> int:
    """Prend un chemin PEM et retourne le numéro de série."""
    return get_serial_number_from_bytes(_read_path(cert_pem_path))


def get_validity_end(cert_pem_path: str):
    """Prend un chemin PEM et retourne la date de fin de validité (UTC)."""
    return get_validity_end_from_bytes(_read_path(cert_pem_path))


def get_validity_start(cert_pem_path: str):
    """Prend un chemin PEM et retourne la date de début de validité (UTC)."""
    return get_validity_start_from_bytes(_read_path(cert_pem_path))
