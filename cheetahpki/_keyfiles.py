"""Écriture des clés et certificats sur disque : nom sûr, rien d'écrasé sans le demander,
clés privées aux droits restreints dès la création.

Module interne. Les erreurs ne citent ni nom ni chemin reçu : voir `_load.py`.
"""
import os
import re
import secrets
import sys

from ._load import system_reason
from .exceptions import CertificateSaveError

# Lettres (toutes langues), chiffres, « _ », espace et . @ + -
# Donc ni séparateur de chemin, ni « : » (lecteur ou flux Windows), ni caractère
# de contrôle.
_UID = re.compile(r"[\w .@+-]+")

# Séparateurs de chemin, « : » (lecteur ou flux Windows) et caractères de contrôle.
_NOT_A_FILE_NAME = re.compile(r"[/\\:\x00-\x1f\x7f]")

# Windows : le mode 600 n'y protège rien. Liste d'accès fermée (« P » : rien n'est
# hérité du dossier), limitée au propriétaire, au système et aux administrateurs.
_WINDOWS_SDDL = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"


def check_uid(uid) -> str:
    """Retourne `uid` en texte, ou lève `ValueError` s'il peut désigner un chemin."""
    text = str(uid)
    if not _UID.fullmatch(text) or text in (".", ".."):
        raise ValueError(
            "uid invalide. Caractères acceptés : lettres, chiffres, espace et . _ - @ +. "
            "Pour choisir le dossier, utiliser `key_directory`."
        )
    return text


def check_password(password) -> None:
    """Refuse un mot de passe vide : la clé serait écrite en clair sans que l'appelant le sache."""
    if password is None:
        return
    if not isinstance(password, str):
        raise ValueError("Le mot de passe doit être une chaîne de caractères.")
    if not password:
        raise ValueError("Mot de passe vide refusé. Pour une clé sans mot de passe : None.")


def default_certificate_name(pseudo) -> str:
    """Nom de fichier tiré de `pseudo`, ou `ValueError` s'il désigne un autre dossier.

    Moins strict que `check_uid` : le nom d'un certificat contient souvent « * » ou
    une apostrophe.
    """
    if _NOT_A_FILE_NAME.search(str(pseudo)):
        raise ValueError(
            "Le champ 'pseudo' sert ici de nom de fichier : / \\ : et les caractères de "
            "contrôle sont refusés. Choisir le nom du fichier avec `output_filename`."
        )
    return f"{pseudo}_certificate.pem"


def certificate_path(folder: str, filename: str, overwrite: bool) -> str:
    """Chemin du certificat. À appeler avant de signer : refuse un fichier existant."""
    if not filename.endswith(".pem"):
        filename += ".pem"
    path = os.path.join(folder, filename)
    if not overwrite:
        refuse_existing(path, "Certificat", CertificateSaveError)
    return path


def save_certificate(path: str, pem: bytes, overwrite: bool) -> None:
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        write_file(path, pem, overwrite=overwrite)
        return
    except Exception as e:
        failure = CertificateSaveError(
            f"Certificat non enregistré : {system_reason(e)}. Vérifier `output_folder` et "
            "`output_filename`.")
    raise failure


def refuse_existing(path: str, label: str, error) -> None:
    if os.path.lexists(path):
        raise error(f"{label} : le fichier existe déjà. Rien n'a été écrit. "
                    "Pour le remplacer : overwrite=True.")


def make_private_directory(path: str) -> None:
    """Crée `path` en 0700 s'il manque. Un dossier existant n'est pas modifié."""
    if not os.path.exists(path):
        os.makedirs(path, mode=0o700, exist_ok=True)


def write_file(path: str, data: bytes, *, private: bool = False, overwrite: bool = False) -> None:
    """Écrit `data` dans `path`. Un lien symbolique n'est jamais suivi.

    `private` : personne d'autre ne peut lire le fichier, même un instant.
    Sans `overwrite`, un fichier existant lève `FileExistsError`. Avec, le contenu va
    dans un fichier neuf du même dossier, déjà protégé, qui prend ensuite la place de
    `path` : un ancien fichier trop ouvert est remplacé, pas réutilisé.
    """
    target = f"{path}.{secrets.token_hex(8)}.tmp" if overwrite else path
    fd = _create_private(target) if private else _create(target, 0o666)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        if overwrite:
            os.replace(target, path)
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise


def _create(path: str, mode: int) -> int:
    """Crée un fichier neuf (échoue s'il existe). Retourne son descripteur."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, mode)


def _create_private(path: str) -> int:
    """Crée un fichier neuf aux droits restreints. Retourne son descripteur."""
    if sys.platform == "win32":
        return _create_private_windows(path)
    return _create(path, 0o600)


def _create_private_windows(path: str) -> int:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD,
                        ctypes.POINTER(wintypes.LPVOID), wintypes.LPVOID)
    convert.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = (wintypes.LPVOID,)
    kernel32.LocalFree.restype = wintypes.LPVOID
    create = kernel32.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.POINTER(SecurityAttributes), wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE

    descriptor = wintypes.LPVOID()
    if not convert(_WINDOWS_SDDL, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(
            ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = create(
            path,
            0x40000000,  # GENERIC_WRITE
            0,           # aucun partage pendant l'écriture
            ctypes.byref(attributes),
            1,           # CREATE_NEW : échoue si le fichier existe
            0x80,        # FILE_ATTRIBUTE_NORMAL
            None,
        )
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel32.LocalFree(descriptor)
    return msvcrt.open_osfhandle(handle, os.O_WRONLY)
