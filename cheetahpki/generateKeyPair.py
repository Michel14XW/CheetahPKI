import os
import warnings
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from ._keyfiles import check_uid, make_private_directory, refuse_existing, write_file
from .exceptions import (KeySaveError,
                         InvalidKeySizeError, KeyPairGenerationError,
                         DirectoryCreationError, UnsupportedAlgorithmError)


@dataclass(frozen=True)
class KeyPairResult:
    """
    Résultat enrichi d'une génération de paire de clés (cheetahpki >= 0.0.16).

    Conçu pour les intégrations Django (vXtend-PKI) qui ont besoin de connaître
    l'état de chiffrement de la clé privée (`is_password_protected`) et son
    empreinte SHA-256 sans devoir recharger la clé.

    La clé privée n'apparaît pas dans `repr()`, pour ne pas finir dans un journal.

    Attributes:
        private_key_pem (bytes): clé privée PEM (chiffrée si mot de passe fourni).
        public_key_pem (bytes): clé publique PEM (SubjectPublicKeyInfo).
        key_algorithm (str): "RSA" | "EC" | "Ed25519" | "Ed448".
        key_size_or_curve (str): taille bits RSA ou nom de courbe EC.
        is_password_protected (bool): True si la clé privée a été chiffrée.
        fingerprint_sha256 (str): empreinte SHA-256 de la clé publique
            au format hex-majuscules séparé par ":".
    """

    private_key_pem: bytes = field(repr=False)
    public_key_pem: bytes
    key_algorithm: str
    key_size_or_curve: str
    is_password_protected: bool
    fingerprint_sha256: str

_EC_CURVES = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
    "P-521": ec.SECP521R1(),
}


def _private_format(algorithm: str, encrypted: bool):
    """RSA en clair garde le format historique « BEGIN RSA PRIVATE KEY ».

    Chiffré, ce format dérive la clé du mot de passe avec un seul tour de MD5 : un
    mot de passe s'y casse vite. PKCS8 (PBES2) est donc utilisé, comme pour EC et Ed*.
    """
    if algorithm == "RSA" and not encrypted:
        return serialization.PrivateFormat.TraditionalOpenSSL
    return serialization.PrivateFormat.PKCS8


def generateKeyPair(uid: str, key_size: int = 4096, key_directory: str = "tmp/keys",
                    private_key_password: str = None,
                    algorithm: str = "RSA", curve: str = "P-256",
                    overwrite: bool = False):
    """
    Génère une paire de clés et les enregistre dans un sous-dossier avec l'UID du propriétaire.

    Le fichier de clé privée n'est lisible que par le compte qui l'a créé (mode 600 ;
    sous Windows, liste d'accès limitée au propriétaire, au système et aux
    administrateurs). Le dossier, s'il est créé ici, est en mode 700. Un disque sans
    droits d'accès (FAT, certains partages réseau) n'offre pas cette protection.

    Args:
        uid (str): Identifiant unique pour le propriétaire des clés. Lettres, chiffres,
            espace et . _ - @ + ; un chemin est refusé.
        key_size (int): Taille des clés RSA en bits (ignoré pour EC/Ed25519/Ed448). Défaut : 4096.
        key_directory (str): Chemin où les clés seront enregistrées. Défaut : "tmp/keys".
        private_key_password (str, optional): Mot de passe pour chiffrer la clé privée.
        algorithm (str): Algorithme de clé — "RSA" (défaut), "EC", "Ed25519", "Ed448".
        curve (str): Courbe pour ECDSA — "P-256" (défaut), "P-384", "P-521" (ignoré pour RSA/Ed25519/Ed448).
        overwrite (bool): Remplacer les fichiers de même `uid`. L'ancienne clé privée est
            alors perdue. Défaut : False, un fichier existant lève `KeySaveError`.

    Returns:
        tuple: (private_key_filename, public_key_filename)

    Raises:
        DirectoryCreationError: Si le répertoire de destination ne peut pas être créé.
        InvalidKeySizeError: Si la taille de clé RSA est invalide.
        UnsupportedAlgorithmError: Si l'algorithme ou la courbe n'est pas supporté(e).
        KeySaveError: Si un des deux fichiers existe déjà, ou ne peut pas être écrit.
        KeyPairGenerationError: Si la génération de la paire de clés échoue.
        ValueError: Si `uid` contient un chemin ou un caractère refusé.

    Warns:
        UserWarning: Si la clé est enregistrée sans mot de passe.
    """
    uid = check_uid(uid)

    try:
        make_private_directory(key_directory)
    except OSError as e:
        raise DirectoryCreationError(f"Erreur lors de la création du répertoire {key_directory}: {e}")

    private_key_filename = os.path.join(key_directory, f"{uid}_private_key.pem")
    public_key_filename = os.path.join(key_directory, f"{uid}_public_key.pem")
    if not overwrite:
        for filename in (private_key_filename, public_key_filename):
            refuse_existing(filename, KeySaveError)

    try:
        if algorithm == "RSA":
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
            )
        elif algorithm == "EC":
            if curve not in _EC_CURVES:
                raise UnsupportedAlgorithmError(
                    f"Courbe EC non supportée : '{curve}'. Valeurs acceptées : {list(_EC_CURVES.keys())}"
                )
            private_key = ec.generate_private_key(
                curve=_EC_CURVES[curve],
            )
        elif algorithm == "Ed25519":
            private_key = Ed25519PrivateKey.generate()
        elif algorithm == "Ed448":
            private_key = Ed448PrivateKey.generate()
        else:
            raise UnsupportedAlgorithmError(
                f"Algorithme non supporté : '{algorithm}'. Valeurs acceptées : RSA, EC, Ed25519, Ed448"
            )
    except UnsupportedAlgorithmError:
        raise
    except ValueError as e:
        raise InvalidKeySizeError(f"Taille de clé invalide : {key_size}. Erreur : {e}")
    except Exception as e:
        raise KeyPairGenerationError(f"Erreur lors de la génération de la paire de clés: {e}")

    if private_key_password and not isinstance(private_key_password, str):
        raise ValueError("Le mot de passe doit être une chaîne de caractères valide.")

    encryption_algorithm = (
        serialization.BestAvailableEncryption(private_key_password.encode())
        if private_key_password else serialization.NoEncryption()
    )

    private_format = _private_format(algorithm, bool(private_key_password))

    if not private_key_password:
        warnings.warn(
            "Clé privée enregistrée sans mot de passe : quiconque lit le fichier peut "
            "l'utiliser. Fournir `private_key_password` pour la chiffrer.",
            UserWarning,
            stacklevel=2,
        )

    try:
        write_file(private_key_filename, private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=private_format,
            encryption_algorithm=encryption_algorithm
        ), private=True, overwrite=overwrite)
    except OSError as e:
        raise KeySaveError(f"Erreur lors de l'enregistrement de la clé privée dans {private_key_filename}: {e}")

    public_key = private_key.public_key()
    try:
        write_file(public_key_filename, public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ), overwrite=overwrite)
    except OSError as e:
        if not overwrite:  # ne pas laisser une moitié de paire
            os.unlink(private_key_filename)
        raise KeySaveError(f"Erreur lors de l'enregistrement de la clé publique dans {public_key_filename}: {e}")

    return private_key_filename, public_key_filename


def generateKeyPairBytes(key_size: int = 4096,
                         private_key_password: str = None,
                         algorithm: str = "RSA",
                         curve: str = "P-256") -> tuple:
    """
    Génère une paire de clés **en mémoire** et retourne les PEM sous forme de bytes,
    sans écrire aucun fichier sur le filesystem.

    Conçue pour les backends de stockage sécurisé comme HashiCorp Vault :
    la clé privée n'est jamais persistée sur disque.

    Args:
        key_size (int): Taille des clés RSA en bits (ignoré pour EC/Ed25519/Ed448). Défaut : 4096.
        private_key_password (str, optional): Mot de passe pour chiffrer la clé privée.
        algorithm (str): Algorithme de clé — "RSA" (défaut), "EC", "Ed25519", "Ed448".
        curve (str): Courbe pour ECDSA — "P-256" (défaut), "P-384", "P-521".

    Returns:
        tuple: (private_key_pem: bytes, public_key_pem: bytes)
            - private_key_pem : clé privée au format PEM (chiffrée si private_key_password fourni)
            - public_key_pem  : clé publique au format PEM (SubjectPublicKeyInfo)

    Raises:
        InvalidKeySizeError: Si la taille de clé RSA est invalide.
        UnsupportedAlgorithmError: Si l'algorithme ou la courbe n'est pas supporté(e).
        KeyPairGenerationError: Si la génération de la paire de clés échoue.

    Exemple (intégration Vault) :
        priv_pem, pub_pem = generateKeyPairBytes(algorithm="EC", curve="P-256")
        vault.store_private_key(uid=user_id, pem_bytes=priv_pem)
    """
    result = generateKeyPairBytesEx(
        key_size=key_size,
        private_key_password=private_key_password,
        algorithm=algorithm,
        curve=curve,
    )
    return result.private_key_pem, result.public_key_pem


def generateKeyPairBytesEx(
    key_size: int = 4096,
    private_key_password: str = None,
    algorithm: str = "RSA",
    curve: str = "P-256",
) -> "KeyPairResult":
    """
    Variante enrichie de `generateKeyPairBytes` retournant un `KeyPairResult`
    (cheetahpki >= 0.0.16). Calcule en plus :
        - `is_password_protected` — pour alimenter directement `KeyPair.is_password_protected`
          côté Django sans relire la clé.
        - `fingerprint_sha256` — empreinte SHA-256 de la clé publique, évite un
          second chargement via `getPublicKeyFingerprintFromBytes`.

    L'algorithme cryptographique est inchangé par rapport à `generateKeyPairBytes` :
    seul le format de retour change.
    """
    try:
        if algorithm == "RSA":
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
            )
        elif algorithm == "EC":
            if curve not in _EC_CURVES:
                raise UnsupportedAlgorithmError(
                    f"Courbe EC non supportée : '{curve}'. Valeurs acceptées : {list(_EC_CURVES.keys())}"
                )
            private_key = ec.generate_private_key(
                curve=_EC_CURVES[curve],
            )
        elif algorithm == "Ed25519":
            private_key = Ed25519PrivateKey.generate()
        elif algorithm == "Ed448":
            private_key = Ed448PrivateKey.generate()
        else:
            raise UnsupportedAlgorithmError(
                f"Algorithme non supporté : '{algorithm}'. Valeurs acceptées : RSA, EC, Ed25519, Ed448"
            )
    except UnsupportedAlgorithmError:
        raise
    except ValueError as e:
        raise InvalidKeySizeError(f"Taille de clé invalide : {key_size}. Erreur : {e}")
    except Exception as e:
        raise KeyPairGenerationError(f"Erreur lors de la génération de la paire de clés: {e}")

    if private_key_password and not isinstance(private_key_password, str):
        raise ValueError("Le mot de passe doit être une chaîne de caractères valide.")

    is_password_protected = bool(private_key_password)
    encryption_algorithm = (
        serialization.BestAvailableEncryption(private_key_password.encode())
        if is_password_protected else serialization.NoEncryption()
    )

    private_format = _private_format(algorithm, is_password_protected)

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=private_format,
        encryption_algorithm=encryption_algorithm,
    )
    public_key = private_key.public_key()
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Empreinte SHA-256 de la clé publique (sur le DER SubjectPublicKeyInfo)
    public_key_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key_der)
    fingerprint_sha256 = ":".join(f"{b:02X}" for b in digest.finalize())

    # Taille ou courbe humainement lisible
    if algorithm == "RSA":
        key_size_or_curve = str(key_size)
    elif algorithm == "EC":
        key_size_or_curve = curve
    elif algorithm == "Ed25519":
        key_size_or_curve = "256"
    else:  # Ed448
        key_size_or_curve = "448"

    return KeyPairResult(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        key_algorithm=algorithm,
        key_size_or_curve=key_size_or_curve,
        is_password_protected=is_password_protected,
        fingerprint_sha256=fingerprint_sha256,
    )


"""
# Exemples d'utilisation :

# RSA 4096 (comportement par défaut — rétrocompatible)
priv, pub = generateKeyPair("alice")

# ECDSA P-256
priv, pub = generateKeyPair("bob", algorithm="EC", curve="P-256")

# ECDSA P-384
priv, pub = generateKeyPair("carol", algorithm="EC", curve="P-384")

# ECDSA P-521
priv, pub = generateKeyPair("dave", algorithm="EC", curve="P-521")

# Ed25519
priv, pub = generateKeyPair("eve", algorithm="Ed25519")

# Ed448
priv, pub = generateKeyPair("frank", algorithm="Ed448")
"""
