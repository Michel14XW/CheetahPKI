"""Module `_keyfiles` : nom sûr et droits restreints dès la création du fichier."""
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cheetahpki import _keyfiles

WINDOWS = sys.platform == "win32"


def sddl(chemin):
    """Liste d'accès Windows en SDDL, indépendante de la langue du système."""
    sortie = chemin + ".acl"
    subprocess.run(["icacls", chemin, "/save", sortie, "/q"], check=True,
                   stdout=subprocess.DEVNULL)
    try:
        with open(sortie, encoding="utf-16-le") as f:
            return f.read().splitlines()[1]
    finally:
        os.unlink(sortie)


class Dossier(unittest.TestCase):
    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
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
            _keyfiles.write_private_file(self.chemin, contenu)
            self.assertEqual(self.lire(), contenu)
        self.assertEqual(os.listdir(self.dossier), ["cle.pem"])

    def test_echec_ne_laisse_aucune_copie_et_garde_l_ancienne_cle(self):
        _keyfiles.write_private_file(self.chemin, b"ancienne")
        with mock.patch.object(_keyfiles.os, "replace", side_effect=OSError("plein")):
            with self.assertRaises(OSError):
                _keyfiles.write_private_file(self.chemin, b"nouvelle")
        self.assertEqual(os.listdir(self.dossier), ["cle.pem"])
        self.assertEqual(self.lire(), b"ancienne")

    def test_ne_reutilise_jamais_un_fichier_temporaire_existant(self):
        with mock.patch.object(_keyfiles.secrets, "token_hex", return_value="piege"):
            piege = self.chemin + ".piege.tmp"
            with open(piege, "wb"):
                pass
            with self.assertRaises(FileExistsError):
                _keyfiles.write_private_file(self.chemin, b"secret")
            self.assertEqual(os.path.getsize(piege), 0)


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

        with mock.patch.object(_keyfiles.os, "open", espion):
            _keyfiles.write_private_file(self.chemin, b"secret")
        self.assertEqual(vus, [(0o600, 0)])
        self.assertEqual(self.mode(self.chemin), 0o600)

    def test_ancien_fichier_ouvert_a_tous(self):
        """Celui qui avait déjà ouvert l'ancien fichier ne voit pas la nouvelle clé."""
        with open(self.chemin, "wb") as f:
            f.write(b"ancienne")
        self.assertEqual(self.mode(self.chemin), 0o666)
        with open(self.chemin, "rb") as curieux:
            _keyfiles.write_private_file(self.chemin, b"nouvelle")
            self.assertEqual(curieux.read(), b"ancienne")
        self.assertEqual(self.mode(self.chemin), 0o600)

    def test_lien_symbolique_non_suivi(self):
        cible = os.path.join(self.dossier, "ailleurs")
        with open(cible, "wb"):
            pass
        os.symlink(cible, self.chemin)
        _keyfiles.write_private_file(self.chemin, b"secret")
        self.assertEqual(os.path.getsize(cible), 0)
        self.assertFalse(os.path.islink(self.chemin))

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
        _keyfiles.write_private_file(self.chemin, b"nouvelle")
        self.verifier_liste_fermee(self.chemin)
        self.assertEqual(self.lire(), b"nouvelle")


if __name__ == "__main__":
    unittest.main()
