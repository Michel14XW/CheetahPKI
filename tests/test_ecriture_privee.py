"""Module `_keyfiles` : nom sûr et droits restreints dès la création du fichier."""
import errno
import os
import re
import stat
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from cheetahpki import _keyfiles
from temporaire import TemporaryDirectory

WINDOWS = sys.platform == "win32"


def ecrire_cle(chemin, contenu):
    """Remplace `chemin` par une clé privée."""
    _keyfiles.write_file(chemin, contenu, private=True, overwrite=True)


def sddl(chemin):
    """Liste d'accès Windows en SDDL, indépendante de la langue du système."""
    sortie = chemin + ".acl"
    subprocess.run(["icacls", chemin, "/save", sortie, "/q"], check=True,
                   stdout=subprocess.DEVNULL)
    try:
        with open(sortie, encoding="utf-16-le") as f:
            return f.read().splitlines()[1]
    finally:
        _keyfiles._retry(os.unlink, sortie)


class Dossier(unittest.TestCase):
    def setUp(self):
        temporaire = TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.dossier = temporaire.name
        self.chemin = os.path.join(self.dossier, "cle.pem")

    def lire(self):
        with open(self.chemin, "rb") as f:
            return f.read()


class Uid(unittest.TestCase):
    def test_acceptes(self):
        for uid in ("alice", "a.b-c_d@e.tg", "Élodie", "Jean Dupont", "a+b@c.tg", "a..b"):
            with self.subTest(uid=uid):
                self.assertEqual(_keyfiles.check_uid(uid), uid)
        self.assertEqual(_keyfiles.check_uid(42), "42")

    def test_chemins_refuses(self):
        for uid in ("../x", "..\\x", "a/b", "a\\b", "/etc/x", "C:x", "x:flux", ".", "..",
                    "", "a\0b", "a\nb", "a\n", "a*b"):
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                _keyfiles.check_uid(uid)


class Ecriture(Dossier):
    def test_contenu_et_remplacement(self):
        for contenu in (b"un\r\n\n", b"deux"):
            ecrire_cle(self.chemin, contenu)
            self.assertEqual(self.lire(), contenu)
        self.assertEqual(os.listdir(self.dossier), ["cle.pem"])

    def test_rien_n_est_ecrase_sans_le_demander(self):
        for prive in (True, False):
            with self.subTest(prive=prive):
                chemin = os.path.join(self.dossier, f"{prive}.pem")
                _keyfiles.write_file(chemin, b"un\r\n\n", private=prive)
                with self.assertRaises(FileExistsError):
                    _keyfiles.write_file(chemin, b"deux", private=prive)
                with open(chemin, "rb") as f:
                    self.assertEqual(f.read(), b"un\r\n\n")

    def test_ecriture_interrompue_ne_laisse_pas_de_fichier_partiel(self):
        for options in ({}, {"private": True}, {"overwrite": True}):
            with self.subTest(**options), self.assertRaises(TypeError):
                _keyfiles.write_file(self.chemin, "pas des octets", **options)
            self.assertEqual(os.listdir(self.dossier), [])

    def test_echec_ne_laisse_aucune_copie_et_garde_l_ancienne_cle(self):
        ecrire_cle(self.chemin, b"ancienne")
        with mock.patch.object(_keyfiles.os, "replace", side_effect=OSError("plein")):
            with self.assertRaises(OSError):
                ecrire_cle(self.chemin, b"nouvelle")
        self.assertEqual(os.listdir(self.dossier), ["cle.pem"])
        self.assertEqual(self.lire(), b"ancienne")

    def test_ne_reutilise_jamais_un_fichier_temporaire_existant(self):
        with mock.patch.object(_keyfiles.secrets, "token_hex", return_value="piege"):
            piege = os.path.join(self.dossier, "cheetahpki-piege.tmp")
            with open(piege, "wb"):
                pass
            with self.assertRaises(FileExistsError):
                ecrire_cle(self.chemin, b"secret")
            self.assertEqual(os.path.getsize(piege), 0)


class Reprise(Dossier):
    """Un antivirus ouvre souvent un fichier dès sa création : Windows refuse alors d'y toucher."""

    @unittest.skipUnless(WINDOWS, "un fichier ouvert se remplace ailleurs que sous Windows")
    def test_fichier_ouvert_un_instant(self):
        ecrire_cle(self.chemin, b"ancienne")
        tenu = open(self.chemin, "rb")
        fin = threading.Timer(0.15, tenu.close)
        fin.start()
        self.addCleanup(fin.join)
        ecrire_cle(self.chemin, b"nouvelle")
        self.assertEqual(self.lire(), b"nouvelle")
        self.assertEqual(os.listdir(self.dossier), ["cle.pem"])

    @unittest.skipUnless(WINDOWS, "un fichier ouvert se remplace ailleurs que sous Windows")
    def test_fichier_toujours_ouvert(self):
        """La vraie erreur sort, en moins de deux secondes."""
        ecrire_cle(self.chemin, b"ancienne")
        debut = time.monotonic()
        with open(self.chemin, "rb"), self.assertRaises(PermissionError):
            ecrire_cle(self.chemin, b"nouvelle")
        self.assertLess(time.monotonic() - debut, 2)
        self.assertEqual(self.lire(), b"ancienne")

    def test_autres_erreurs_levees_tout_de_suite(self):
        for erreur in (PermissionError(errno.EACCES, "droits"), FileNotFoundError("absent"),
                       OSError(errno.ENOSPC, "plein")):
            action = mock.Mock(side_effect=erreur)
            with self.subTest(erreur=erreur), self.assertRaises(type(erreur)):
                _keyfiles._retry(action)
            action.assert_called_once()


@unittest.skipIf(WINDOWS, "droits POSIX")
class DroitsPosix(Dossier):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0))  # le cas le plus défavorable

    def mode(self, chemin):
        return stat.S_IMODE(os.stat(chemin).st_mode)

    def test_mode_600_avant_le_premier_octet(self):
        vus = []
        vrai_open = os.open

        def espion(*args, **kwargs):
            fd = vrai_open(*args, **kwargs)
            etat = os.fstat(fd)
            vus.append((stat.S_IMODE(etat.st_mode), etat.st_size))
            return fd

        for remplacer in (False, True):
            with mock.patch.object(_keyfiles.os, "open", espion):
                _keyfiles.write_file(self.chemin, b"secret", private=True, overwrite=remplacer)
            self.assertEqual(self.mode(self.chemin), 0o600)
        self.assertEqual(vus, [(0o600, 0)] * 2)

    def test_ancien_fichier_ouvert_a_tous(self):
        """Celui qui avait déjà ouvert l'ancien fichier ne voit pas la nouvelle clé."""
        with open(self.chemin, "wb") as f:
            f.write(b"ancienne")
        self.assertEqual(self.mode(self.chemin), 0o666)
        with open(self.chemin, "rb") as curieux:
            ecrire_cle(self.chemin, b"nouvelle")
            self.assertEqual(curieux.read(), b"ancienne")
        self.assertEqual(self.mode(self.chemin), 0o600)

    def test_lien_symbolique_non_suivi(self):
        """Ni pour la clé privée, ni pour la clé publique ou un certificat."""
        for prive in (True, False):
            for cible_existe in (True, False):
                with self.subTest(prive=prive, cible_existe=cible_existe):
                    cible = os.path.join(self.dossier, f"ailleurs-{prive}-{cible_existe}")
                    if cible_existe:
                        with open(cible, "wb"):
                            pass
                    os.symlink(cible, self.chemin)
                    with self.assertRaises(FileExistsError):
                        _keyfiles.write_file(self.chemin, b"cle", private=prive)
                    _keyfiles.write_file(self.chemin, b"cle", private=prive, overwrite=True)
                    self.assertFalse(os.path.islink(self.chemin))
                    self.assertEqual(os.path.exists(cible), cible_existe)
                    if cible_existe:
                        self.assertEqual(os.path.getsize(cible), 0)
                    os.unlink(self.chemin)

    def test_dossier_700_seulement_s_il_est_cree(self):
        neuf = os.path.join(self.dossier, "a", "cles")
        _keyfiles.make_private_directory(neuf)
        self.assertEqual(self.mode(neuf), 0o700)
        os.chmod(neuf, 0o755)
        _keyfiles.make_private_directory(neuf)
        self.assertEqual(self.mode(neuf), 0o755)


@unittest.skipUnless(WINDOWS, "listes d'accès Windows")
class DroitsWindows(Dossier):
    def verifier_liste_fermee(self, chemin):
        acl = sddl(chemin)
        self.assertTrue(acl.startswith("D:P"), acl)  # héritage coupé
        self.assertEqual(set(re.findall(r";([^;()]+)\)", acl)), {"OW", "SY", "BA"}, acl)

    def test_liste_fermee_avant_le_premier_octet(self):
        fd = _keyfiles._create_private(self.chemin)
        os.close(fd)
        self.assertEqual(os.path.getsize(self.chemin), 0)
        self.verifier_liste_fermee(self.chemin)

    def test_ancien_fichier_ouvert_a_tous(self):
        with open(self.chemin, "wb") as f:
            f.write(b"ancienne")
        self.assertNotIn("D:P", sddl(self.chemin))
        ecrire_cle(self.chemin, b"nouvelle")
        self.verifier_liste_fermee(self.chemin)
        self.assertEqual(self.lire(), b"nouvelle")


if __name__ == "__main__":
    unittest.main()
