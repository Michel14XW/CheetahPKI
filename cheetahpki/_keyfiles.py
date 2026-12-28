"""Écriture des clés et certificats sur disque : nom sûr, rien d'écrasé sans le demander,
clés privées aux droits restreints dès la création.

Module interne. Les erreurs ne citent ni nom ni chemin reçu : voir `_load.py`.
"""
import errno
import os
import re
import secrets
import sys
import time
import unicodedata
from contextlib import contextmanager

from ._load import system_reason
from .exceptions import CertificateSaveError

# Lettres (toutes langues), chiffres, « _ », espace et . @ + -
# Donc ni séparateur de chemin, ni « : » (lecteur ou flux Windows), ni caractère
# de contrôle.
_UID = re.compile(r"[\w .@+-]+")

# Séparateurs de chemin, « : » (lecteur ou flux Windows) et caractères de contrôle.
_NOT_A_FILE_NAME = re.compile(r"[/\\:\x00-\x1f\x7f]")

# Nom affiché autrement qu'il n'est écrit. D'abord les principales imitations de « / »,
# « \ » et « : », puis des caractères invisibles que leur catégorie Unicode ne trahit pas.
_MISLEADING = re.compile(
    r"[\u2044\u2215\u2571\u27cb\u29f8\uff0f\u2216\u2572\u27cd\u29f5\u29f9\ufe68\uff3c"
    r"\u2236\ua789\ufe55\uff1a"
    r"\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
    r"\U000e0100-\U000e01ef]")
# Contrôle, format (invisibles, sens de lecture), moitié de caractère, sauts de ligne.
_INVISIBLE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}

# Refusés en plus par Windows dans un nom de fichier.
_NOT_ON_WINDOWS = re.compile(r'[*?<>|"]')

# Windows : le mode 600 n'y protège rien. Liste d'accès fermée (« P » : rien n'est
# hérité du dossier), limitée au propriétaire, au système et aux administrateurs.
_WINDOWS_SDDL = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"

# Attente d'un autre appel qui écrit une paire dans le même dossier (quelques
# millisecondes en temps normal).
_LOCK_SECONDS = 10

# Windows : un antivirus ou une indexation ouvre souvent un fichier dès sa création, et
# empêche de le renommer ou de l'effacer pendant quelques millisecondes. Attentes entre
# deux essais, 0,8 s en tout ; ensuite la vraie erreur est levée. Codes repris : accès
# refusé (aussi donné pour un fichier ouvert), fichier ouvert ailleurs, partie verrouillée.
_RETRY_DELAYS = (0.01, 0.02, 0.05, 0.1, 0.2, 0.4)
_RETRY_ERRORS = (5, 32, 33)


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
    """Refuse un mot de passe inutilisable, avant de générer la clé.

    Vide, il donnerait une clé écrite en clair sans que l'appelant le sache.
    """
    if password is None:
        return
    if not isinstance(password, str):
        raise ValueError("Le mot de passe doit être une chaîne de caractères.")
    if not password:
        raise ValueError("Mot de passe vide refusé. Pour une clé sans mot de passe : None.")
    try:
        password.encode("utf-8")
        return
    except UnicodeEncodeError:  # l'erreur d'origine contient le mot de passe
        pass
    raise ValueError("Mot de passe refusé : il contient un caractère invalide en UTF-8.")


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
    if _MISLEADING.search(str(pseudo)) or any(
            unicodedata.category(c) in _INVISIBLE_CATEGORIES for c in str(pseudo)):
        raise ValueError(
            "Le champ 'pseudo' sert ici de nom de fichier : il contient un caractère Unicode "
            "trompeur (invisible, sens de lecture inversé, fausse barre oblique ou faux "
            "« : »). Choisir le nom du fichier avec `output_filename`."
        )
    if _refused_by_windows(str(pseudo)):
        raise ValueError(
            "Le champ 'pseudo' sert ici de nom de fichier : Windows y refuse * ? < > | et "
            "les guillemets. Choisir le nom du fichier avec `output_filename`."
        )
    return f"{pseudo}_certificate.pem"


def _refused_by_windows(name: str) -> bool:
    return sys.platform == "win32" and _NOT_ON_WINDOWS.search(name) is not None


def certificate_path(folder: str, filename: str, overwrite: bool) -> str:
    """Chemin du certificat. À appeler avant de signer : refuse un nom impossible ou pris."""
    if not filename.endswith(".pem"):
        filename += ".pem"
    if _refused_by_windows(os.path.basename(filename)):
        raise CertificateSaveError(
            "`output_filename` : Windows refuse * ? < > | et les guillemets dans un nom de "
            "fichier. Rien n'a été signé.")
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
            "`output_filename`. Le certificat est déjà signé : le reprendre dans l'attribut "
            "`certificate_pem` de cette erreur.")
        failure.certificate_pem = pem
    raise failure


def refuse_existing(path: str, label: str, error, advice: str = "") -> None:
    if os.path.lexists(path):
        raise error(f"{label} : le fichier existe déjà. Rien n'a été écrit. "
                    f"Pour le remplacer : overwrite=True.{advice}")


def has_leftovers(folder: str) -> bool:
    """`True` s'il reste des fichiers temporaires d'une écriture interrompue ou en cours."""
    try:
        return any(name.startswith("cheetahpki-") and name.endswith(".tmp")
                   for name in os.listdir(folder))
    except OSError:
        return False


def make_private_directory(path: str) -> None:
    """Crée `path` en 0700 s'il manque. Un dossier existant n'est pas modifié."""
    if not os.path.exists(path):
        os.makedirs(path, mode=0o700, exist_ok=True)


def write_file(path: str, data: bytes, *, private: bool = False, overwrite: bool = False) -> None:
    """Écrit `data` dans `path`. Un lien symbolique n'est jamais suivi.

    `private` : personne d'autre ne peut lire le fichier, même un instant.
    Sans `overwrite`, un fichier existant lève `FileExistsError`.
    """
    temporary = _write_temporary(path, data, private)
    try:
        _place(temporary, path, overwrite)
    finally:
        _discard(temporary)


def write_pair(private_path: str, private_data: bytes, public_path: str, public_data: bytes,
               *, overwrite: bool = False) -> None:
    """Écrit les deux clés d'une paire dans un même dossier, ou ne change rien.

    Les deux fichiers sont d'abord écrits en entier à côté. La clé publique est mise en
    place la première : en cas d'échec l'ancienne est remise. L'ancienne clé privée n'est
    donc remplacée, d'un seul coup, que lorsque plus rien ne peut échouer. Un arrêt brutal
    entre les deux laisse l'ancienne clé privée, dont la clé publique se recalcule.

    Deux appels simultanés passent l'un après l'autre.
    """
    private_new = public_new = private_id = public_id = saved = None
    public_placed = False
    with _lock(os.path.dirname(private_path) or "."):
        try:
            private_new = _write_temporary(private_path, private_data, True)
            public_new = _write_temporary(public_path, public_data, False)
            private_id, public_id = os.lstat(private_new), os.lstat(public_new)
            if overwrite:
                saved = _save(public_path)
            _place(public_new, public_path, overwrite)
            public_placed = True
            _place(private_new, private_path, overwrite)
        except BaseException:
            # Ctrl+C peut arriver juste après une mise en place : regarder le disque.
            if public_id and not _is_file(private_path, private_id) and (
                    public_placed or _is_file(public_path, public_id)):
                try:
                    if saved:
                        _retry(os.replace, saved, public_path)
                    else:
                        _retry(os.unlink, public_path)
                except OSError as exc:
                    saved = None  # ne pas effacer la copie
                    raise OSError(exc.errno, "la nouvelle clé publique est en place mais pas la "
                                  "clé privée, qui n'a pas changé ; recalculer la clé publique "
                                  "à partir de la clé privée")
            raise
        finally:
            for temporary in (private_new, public_new, saved):
                if temporary:
                    _discard(temporary)


def _temporary_name(path: str) -> str:
    """Nom neuf dans le dossier de `path` : la mise en place ne change pas de disque."""
    return os.path.join(os.path.dirname(path), f"cheetahpki-{secrets.token_hex(8)}.tmp")


def _write_temporary(path: str, data: bytes, private: bool) -> str:
    """Écrit `data` dans un fichier neuf à côté de `path`. Retourne son nom."""
    temporary = _temporary_name(path)
    fd = _create_private(temporary) if private else _create(temporary, 0o666)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())  # sinon une coupure de courant peut laisser un fichier vide
        if not private and os.path.isfile(path) and not os.path.islink(path):
            # Remplacé, il garde ses droits : un serveur web peut avoir à lire une CRL.
            os.chmod(temporary, os.stat(path).st_mode & 0o666)
    except BaseException:
        _discard(temporary)
        raise
    return temporary


def _place(temporary: str, path: str, overwrite: bool) -> None:
    """Donne à `temporary` le nom `path`, en une seule opération du système."""
    if overwrite:
        _retry(os.replace, temporary, path)
    elif sys.platform == "win32":
        _retry(os.rename, temporary, path)  # échoue si `path` existe
    else:
        try:
            os.link(temporary, path)  # échoue si `path` existe ; `rename` l'écraserait
        except FileExistsError:
            raise
        except OSError:  # disque sans liens (FAT, certains partages) : réserver le nom
            os.close(_create(path, 0o600))
            try:
                os.replace(temporary, path)
            except BaseException:
                _discard(path)
                raise


def _save(path: str):
    """Copie de `path` à remettre en cas d'échec, ou `None` s'il n'existe pas."""
    if not os.path.lexists(path):
        return None
    saved = _temporary_name(path)
    options = {"follow_symlinks": False} if os.link in os.supports_follow_symlinks else {}
    try:
        os.link(path, saved, **options)  # même fichier : droits et propriétaire gardés
        return saved
    except OSError:
        with open(path, "rb") as f:
            return _write_temporary(path, f.read(), False)


def _is_file(path: str, identity: os.stat_result) -> bool:
    try:
        return os.path.samestat(os.lstat(path), identity)
    except OSError:
        return False


def _retry(action, *args):
    """`action(*args)`, repris sous Windows si un autre programme tient le fichier ouvert."""
    for delay in _RETRY_DELAYS:
        try:
            return action(*args)
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in _RETRY_ERRORS:
                raise
        time.sleep(delay)
    return action(*args)


def _discard(path: str) -> None:
    try:
        _retry(os.unlink, path)
    except OSError:
        pass


@contextmanager
def _lock(folder: str):
    """Un seul appel à la fois écrit une paire dans `folder`, tous programmes confondus.

    Le système lève le verrou si le programme s'arrête. Un disque qui ne connaît pas les
    verrous (certains partages réseau) ne protège pas des appels simultanés.
    """
    deadline = time.monotonic() + _LOCK_SECONDS
    take = _lock_windows if sys.platform == "win32" else _lock_posix
    while (fd := take(folder)) is None:
        if time.monotonic() > deadline:
            raise TimeoutError(errno.ETIMEDOUT, "un autre appel écrit déjà dans ce dossier")
        time.sleep(0.01)
    try:
        yield
    finally:
        if fd >= 0:
            if sys.platform != "win32":  # un processus fils créé entre-temps le garderait
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _lock_posix(folder: str):
    """Descripteur du verrou, `None` s'il est pris, -1 si le disque n'en a pas."""
    import fcntl
    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:
        return -1
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        return None if isinstance(exc, BlockingIOError) else -1
    return fd


def _lock_windows(folder: str):
    """Fichier sans partage, effacé par Windows à sa fermeture. `None` s'il est pris."""
    try:
        return _retry(_create_windows, os.path.join(folder, "cheetahpki.lock"), True)
    except PermissionError as exc:
        if exc.winerror == 32:  # ouvert par un autre appel
            return None
        raise


def _create(path: str, mode: int) -> int:
    """Crée un fichier neuf (échoue s'il existe). Retourne son descripteur."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, mode)


def _create_private(path: str) -> int:
    """Crée un fichier neuf aux droits restreints. Retourne son descripteur."""
    if sys.platform == "win32":
        return _create_windows(path)
    return _create(path, 0o600)


def _create_windows(path: str, lock: bool = False) -> int:
    """Ouvre `path` sans partage : fichier neuf à la liste d'accès fermée, ou verrou."""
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
            0x40010000 if lock else 0x40000000,  # GENERIC_WRITE, et DELETE pour le verrou
            0,                                   # aucun partage tant qu'il est ouvert
            None if lock else ctypes.byref(attributes),
            4 if lock else 1,                    # OPEN_ALWAYS ; CREATE_NEW échoue s'il existe
            # NORMAL. Verrou : aussi DELETE_ON_CLOSE et OPEN_REPARSE_POINT. Sans ce dernier,
            # un lien symbolique à ce nom ferait effacer le fichier qu'il désigne.
            0x04200080 if lock else 0x80,
            None,
        )
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel32.LocalFree(descriptor)
    return msvcrt.open_osfhandle(handle, os.O_WRONLY)
