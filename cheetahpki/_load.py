"""Lecture des fichiers, clés et certificats sans jamais citer leur contenu.

Module interne. `cryptography` et le système recopient parfois dans leurs erreurs ce
qu'ils ont reçu : l'en-tête d'un PEM mal coupé, une clé donnée à la place d'un chemin.
Une clé privée finirait alors dans un journal. Aucun chemin reçu n'est donc cité, et les
erreurs sont levées hors des blocs `except` : celle d'origine n'y reste pas attachée,
même masquée.
"""
import errno

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

# Début du message de `cryptography` -> motif fixe.
_REASONS = (
    ("Password was not given", "mot de passe requis, la clé est chiffrée"),
    ("Password was given", "mot de passe fourni, mais la clé n'est pas chiffrée"),
    ("Incorrect password", "mot de passe incorrect"),
    ("Valid PEM but no", "PEM valide, mais pas du type attendu"),
    ("Unable to load PEM", "PEM mal formé, vérifier les lignes BEGIN et END et les "
                           "retours à la ligne"),
)


def reason(exc: Exception) -> str:
    """Motif fixe pour `exc`. Rien n'est repris de son message."""
    if isinstance(exc, UnicodeEncodeError):
        return "mot de passe contenant un caractère invalide en UTF-8"
    text = str(exc)
    for start, motif in _REASONS:
        if text.startswith(start):
            return motif
    return f"contenu illisible ({type(exc).__name__})"


def system_reason(exc: Exception) -> str:
    """Motif du système, sans le chemin que `str(exc)` ajoute."""
    return getattr(exc, "strerror", None) or type(exc).__name__


def load(loader, data, label: str, error=None):
    """Retourne `loader(data)`. Un échec lève `error`, ou à défaut le type d'origine."""
    try:
        return loader(data)
    except Exception as exc:
        if error is None:
            error = next((kind for kind in (TypeError, UnsupportedAlgorithm)
                          if isinstance(exc, kind)), ValueError)
        failure = error(f"{label} : {reason(exc)}.")
    raise failure


def load_private_key(pem: bytes, password, label: str, error=None):
    def loader(data):
        return serialization.load_pem_private_key(
            data, password=password.encode() if password else None)
    return load(loader, pem, label, error)


def load_public_key(pem: bytes, label: str, error=None):
    return load(serialization.load_pem_public_key, pem, label, error)


def load_certificate(pem: bytes, label: str, error=None):
    return load(x509.load_pem_x509_certificate, pem, label, error)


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
