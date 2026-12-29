"""Lecture des fichiers, clés et certificats sans jamais citer leur contenu.

Module interne. `cryptography` et le système recopient parfois dans leurs erreurs ce
qu'ils ont reçu : l'en-tête d'un PEM mal coupé, une clé donnée à la place d'un chemin.
Une clé privée finirait alors dans un journal. Aucun chemin reçu n'est donc cité, et les
erreurs sont levées hors des blocs `except` : celle d'origine n'y reste pas attachée,
même masquée.
"""
import errno
import functools
import ipaddress

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, mldsa

from .exceptions import (CertificateSigningError, PrivateKeyLoadError,
                         UnsupportedAlgorithmError)

# Clés qui signent sans hachage choisi à part : `sign(cle, None)`.
NO_HASH_KEYS = (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey, mldsa.MLDSA44PrivateKey,
                mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)

# AES-CBC ne contrôle pas la clé : un mauvais mot de passe semble la déchiffrer environ une
# fois sur 256, puis elle est illisible. Un seul motif pour les deux cas.
WRONG_PASSWORD = "mot de passe incorrect ou clé abîmée"

# Début du message de `cryptography` -> motif fixe.
_REASONS = (
    ("Password was not given", "mot de passe requis, la clé est chiffrée"),
    ("Password was given", "mot de passe fourni, mais la clé n'est pas chiffrée"),
    ("Incorrect password", WRONG_PASSWORD),
    ("Valid PEM but no", "PEM valide, mais pas du type attendu"),
    ("Unable to load PEM", "PEM mal formé, vérifier les lignes BEGIN et END et les "
                           "retours à la ligne"),
)


def reason(exc: Exception, unreadable: str = None) -> str:
    """Motif fixe pour `exc`. Rien n'est repris de son message.

    `unreadable` : motif d'un contenu illisible, sinon le type de l'erreur est donné.
    """
    if isinstance(exc, UnicodeEncodeError):
        return "mot de passe contenant un caractère invalide en UTF-8"
    text = str(exc)
    for start, motif in _REASONS:
        if text.startswith(start):
            return motif
    if unreadable and isinstance(exc, ValueError):
        return unreadable
    return f"contenu illisible ({type(exc).__name__})"


def system_reason(exc: Exception) -> str:
    """Motif du système, sans le chemin que `str(exc)` ajoute."""
    return getattr(exc, "strerror", None) or type(exc).__name__


def hide_received_text(function):
    """Un champ impossible à encoder lève `ValueError`, sans le texte reçu.

    `UnicodeEncodeError` le garde en entier dans son attribut `object`. `cryptography` la
    laisse parfois attachée à sa propre erreur.
    """
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except UnicodeEncodeError as exc:
            message = f"Un champ contient un caractère impossible à écrire en {exc.encoding}."
        except ValueError as exc:
            if not isinstance(exc.__context__, UnicodeEncodeError):
                raise
            message = str(exc)
        raise ValueError(message)
    return wrapper


def parse_ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        pass
    raise ValueError("Adresse IP invalide. Attendu : 192.0.2.1 ou 2001:db8::1, sans masque.")


def load(loader, data, label: str, error=None, unreadable: str = None):
    """Retourne `loader(data)`. Un échec lève `error`, ou à défaut le type d'origine."""
    try:
        return loader(data)
    except Exception as exc:
        if error is None:
            error = next((kind for kind in (TypeError, UnsupportedAlgorithm)
                          if isinstance(exc, kind)), ValueError)
        failure = error(f"{label} : {reason(exc, unreadable)}.")
    raise failure


def load_private_key(pem: bytes, password, label: str, error=None):
    from .pqc import is_clear_mldsa_key, load_mldsa_private_key  # ici : `pqc` importe ce module

    def loader(data):
        return serialization.load_pem_private_key(
            data, password=password.encode() if password else None)

    if not (isinstance(pem, bytes) and b"-----BEGIN PQC ENCRYPTED PRIVATE KEY-----" in pem):
        encrypted = password and isinstance(pem, bytes) and b"ENCRYPTED" in pem
        try:
            return load(loader, pem, label, error, WRONG_PASSWORD if encrypted else None)
        except Exception as exc:
            failure = exc
        # `cryptography` ne lit une clé ML-DSA que si elle contient la graine seule. OpenSSL
        # écrit par défaut la graine et la forme développée.
        if password or not is_clear_mldsa_key(pem):
            raise failure
    try:
        return load_mldsa_private_key(pem, password)
    except PrivateKeyLoadError as exc:  # texte fixe, rien du PEM reçu
        failure = (error or ValueError)(f"{label} : {exc}")
    raise failure


def load_public_key(pem: bytes, label: str, error=None):
    return load(serialization.load_pem_public_key, pem, label, error)


def load_certificate(pem: bytes, label: str, error=None):
    return load(x509.load_pem_x509_certificate, pem, label, error)


CA_KEY_MISMATCH = ("La clé privée de la CA ne correspond pas à son certificat ou à sa clé "
                   "publique. Vérifier que les deux vont ensemble.")


def check_ca_key(ca_cert, ca_private_key) -> None:
    """Refuse de signer si la clé n'est pas celle du certificat de la CA.

    Une clé RSA-PSS ne peut signer qu'en PSS (RFC 4055 §1.2) ; ici, RSA signe en PKCS#1 v1.5.
    """
    if ca_cert.public_key_algorithm_oid == x509.PublicKeyAlgorithmOID.RSASSA_PSS:
        raise UnsupportedAlgorithmError(
            "CA à clé RSA-PSS non prise en charge : ses certificats seraient refusés. Utiliser "
            "une CA à clé RSA ordinaire, EC, Ed25519, Ed448 ou ML-DSA.")
    try:
        same = ca_cert.public_key() == ca_private_key.public_key()
    except (UnsupportedAlgorithm, ValueError):  # clé d'un type que `cryptography` ne lit pas
        same = False
    if not same:
        raise CertificateSigningError(CA_KEY_MISMATCH)


def ca_key_identifier(ca_cert):
    """Identifiant de clé (SKI) écrit dans le certificat de la CA, ou None s'il n'y en a pas."""
    try:
        return ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except Exception:  # absent, ou autre extension que `cryptography` refuse de lire
        return None


def authority_key_identifier(ca_cert, ca_public_key) -> x509.AuthorityKeyIdentifier:
    """Le même identifiant que dans le certificat de la CA (RFC 5280 §4.2.1.1).

    Une autre CA peut le calculer autrement qu'ici. S'il diffère, OpenSSL ne trouve pas
    l'émetteur du certificat ou de la CRL.
    """
    identifier = ca_key_identifier(ca_cert)
    if identifier:
        return x509.AuthorityKeyIdentifier(identifier, None, None)
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_public_key)


def read_file(path, label: str, error=None) -> bytes:
    """Contenu de `path`. Fichier absent : `error`, ou à défaut `FileNotFoundError`.

    Les autres erreurs du système gardent leur type et leur `errno`.
    """
    def missing(message):
        return error(message) if error else FileNotFoundError(errno.ENOENT, message)

    if "-----BEGIN" in str(path):
        raise missing(f"{label} : un chemin de fichier est attendu, pas le contenu d'un PEM.")
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        failure = missing(f"{label} : fichier introuvable. Vérifier le chemin donné.")
    except OSError as exc:
        failure = OSError(exc.errno, f"{label} : lecture impossible, {system_reason(exc)}")
    except ValueError:  # octet nul, caractère impossible dans un nom de fichier
        failure = ValueError(f"{label} : le chemin donné n'est pas un nom de fichier valide.")
    raise failure
