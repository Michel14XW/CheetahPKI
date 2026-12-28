"""generateKeyPair : droits du fichier, uid, avertissement, affichage des résultats."""
import os
import stat
import sys
import tempfile
import unittest
import warnings
from unittest import mock

import cheetahpki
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
        for _ in range(2):  # création, puis remplacement
            privee, publique = self.generer()
            self.assertEqual(stat.S_IMODE(os.stat(privee).st_mode), 0o600)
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
                self.generer()
        self.assertEqual(os.listdir(self.dossier), [])

    def test_avertit_sans_mot_de_passe(self):
        with self.assertWarnsRegex(UserWarning, "sans mot de passe"):
            self.generer(private_key_password=None)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            self.generer()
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
