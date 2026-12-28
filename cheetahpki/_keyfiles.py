"""Écriture des clés privées sur disque : nom sûr, droits restreints dès la création.

Module interne, sans dépendance hors bibliothèque standard.
"""
import os
import re
import secrets
import sys

# Lettres (toutes langues), chiffres, « _ », espace et . @ + -
# Donc ni séparateur de chemin, ni « : » (lecteur ou flux Windows), ni caractère
# de contrôle.
_UID = re.compile(r"[\w .@+-]+")

# Windows : le mode 600 n'y protège rien. Liste d'accès fermée (« P » : rien n'est
# hérité du dossier), limitée au propriétaire, au système et aux administrateurs.
_WINDOWS_SDDL = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"


def check_uid(uid) -> str:
    """Retourne `uid` en texte, ou lève `ValueError` s'il peut désigner un chemin."""
    text = str(uid)
    if not _UID.fullmatch(text) or text in (".", ".."):
        raise ValueError(
            f"uid invalide : {text!r}. Caractères acceptés : lettres, chiffres, espace "
            "et . _ - @ +. Pour choisir le dossier, utiliser `key_directory`."
        )
    return text


def make_private_directory(path: str) -> None:
    """Crée `path` en 0700 s'il manque. Un dossier existant n'est pas modifié."""
    if not os.path.exists(path):
        os.makedirs(path, mode=0o700, exist_ok=True)


def write_private_file(path: str, data: bytes) -> None:
    """Écrit `data` dans `path`, sans que personne d'autre puisse le lire, même un instant.

    Le contenu va dans un fichier neuf du même dossier, déjà protégé, qui prend
    ensuite la place de `path`. Un ancien fichier trop ouvert est donc remplacé,
    pas réutilisé, et un lien symbolique n'est pas suivi.
    """
    temporary = f"{path}.{secrets.token_hex(8)}.tmp"
    fd = _create_private(temporary)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _create_private(path: str) -> int:
    """Crée un fichier neuf aux droits restreints. Retourne son descripteur."""
    if sys.platform == "win32":
        return _create_private_windows(path)
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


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
