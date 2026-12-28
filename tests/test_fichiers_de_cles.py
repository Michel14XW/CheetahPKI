"""generateKeyPair : droits du fichier, uid, avertissement, affichage des résultats."""
import os
import stat
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

import cheetahpki
from cheetahpki import _keyfiles
from cheetahpki import KeyPairResult, PQCKeyPairResult, generateKeyPair, generateKeyPairBytesEx

MDP = "mot-de-passe-de-test"


class FichiersDeCles(unittest.TestCase):
    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.racine = temporaire.name
        self.dossier = os.path.join(self.racine, "cles")

    def generer(self, uid="alice", **options):
        options.setdefault("private_key_password", MDP)
        return generateKeyPair(uid, key_directory=self.dossier, algorithm="EC", **options)

    @unittest.skipIf(sys.platform == "win32", "droits POSIX ; Windows : test_ecriture_privee")
    def test_cle_privee_en_600_et_dossier_en_700(self):
        self.addCleanup(os.umask, os.umask(0))
        for remplacer in (False, True):
            privee, publique = self.generer(overwrite=remplacer)
            self.assertEqual(stat.S_IMODE(os.stat(privee).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(publique).st_mode), 0o666)  # umask 0
            os.chmod(privee, 0o644)
        self.assertEqual(stat.S_IMODE(os.stat(self.dossier).st_mode), 0o700)

    def test_uid_contenant_un_chemin_refuse_sans_rien_creer(self):
        for uid in ("../evade", "..\\evade", "sous/dossier",
                    os.path.join(self.racine, "evade"), "C:evade", ".."):
            with self.subTest(uid=uid), self.assertRaisesRegex(ValueError, "uid invalide"):
                self.generer(uid)
        self.assertEqual(os.listdir(self.racine), [])

    def test_uid_entier_toujours_accepte(self):
        self.assertTrue(self.generer(42)[0].endswith("42_private_key.pem"))

    def test_erreur_d_ecriture_annoncee(self):
        with mock.patch("os.replace", side_effect=OSError("disque plein")):
            with self.assertRaises(cheetahpki.KeySaveError):
                self.generer(overwrite=True)
        self.assertEqual(os.listdir(self.dossier), [])

    def test_pas_de_moitie_de_paire(self):
        """La clé publique ne peut pas être écrite : la privée ne reste pas seule."""
        vrai = _keyfiles.write_file

        def ecrire(chemin, contenu, *, private=False, overwrite=False):
            if not private:
                raise OSError("disque plein")
            vrai(chemin, contenu, private=private, overwrite=overwrite)

        with mock.patch.object(sys.modules["cheetahpki.generateKeyPair"], "write_file", ecrire):
            with self.assertRaises(cheetahpki.KeySaveError):
                self.generer()
        self.assertEqual(os.listdir(self.dossier), [])

    def contenu(self):
        return {nom: Path(self.dossier, nom).read_bytes() for nom in os.listdir(self.dossier)}

    def test_cle_existante_jamais_ecrasee_sans_le_demander(self):
        privee, publique = self.generer()
        avant = self.contenu()
        with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà.*overwrite=True"):
            self.generer()
        self.assertEqual(self.contenu(), avant)
        self.assertEqual(self.generer(overwrite=True), (privee, publique))
        self.assertTrue(all(self.contenu()[nom] != avant[nom] for nom in avant))

    def test_une_seule_des_deux_cles_suffit_a_refuser(self):
        for nom in ("alice_private_key.pem", "alice_public_key.pem"):
            with self.subTest(present=nom):
                os.makedirs(self.dossier, exist_ok=True)
                Path(self.dossier, nom).write_bytes(b"existante")
                with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà"):
                    self.generer()
                self.assertEqual(self.contenu(), {nom: b"existante"})
                os.unlink(os.path.join(self.dossier, nom))

    @unittest.skipUnless(sys.platform == "win32", "noms sans casse : Windows")
    def test_meme_nom_a_la_casse_pres(self):
        self.generer("Alice")
        with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà"):
            self.generer("alice")

    def test_avertit_sans_mot_de_passe(self):
        with self.assertWarnsRegex(UserWarning, "sans mot de passe"):
            self.generer(private_key_password=None)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            self.generer("bob")
            generateKeyPairBytesEx(algorithm="EC")  # rien sur disque : pas d'avertissement


class Affichage(unittest.TestCase):
    def test_la_cle_privee_n_apparait_pas_dans_repr(self):
        r = generateKeyPairBytesEx(algorithm="EC")
        self.assertIn(b"PRIVATE KEY", r.private_key_pem)
        pqc = PQCKeyPairResult(b"-----BEGIN PRIVATE KEY-----", b"pub", "ML-DSA-65", "ML-DSA-65",
                               False, "AA", "liboqs", False, b"pub", b"SECRET-BRUT")
        for resultat in (r, pqc):
            with self.subTest(type=type(resultat).__name__):
                self.assertNotIn("PRIVATE KEY", repr(resultat))
                self.assertNotIn("SECRET-BRUT", f"{resultat}")
                self.assertIn("key_algorithm", repr(resultat))

    def test_champs_et_ordre_inchanges(self):
        self.assertEqual(list(KeyPairResult.__dataclass_fields__), [
            "private_key_pem", "public_key_pem", "key_algorithm", "key_size_or_curve",
            "is_password_protected", "fingerprint_sha256"])


if __name__ == "__main__":
    unittest.main()
