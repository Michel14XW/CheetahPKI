"""Les quatre défauts post-quantiques annoncés dans le CHANGELOG de la 0.0.25.

N'utilise que ce qui existait déjà en 0.0.25 : chaque test y échoue.
"""
import os
import subprocess
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

import cheetahpki as pki
from cheetahpki import pqc
from temporaire import TemporaryDirectory

MDP = "mot-de-passe-de-test"
SUJET = dict(pseudo="alice", company="ACME", department="", city="", region="",
             country_code="TG", email="", valid_days=10)


class DefautsDeLa0025(unittest.TestCase):
    def test_une_cle_qui_n_en_est_pas_une_n_est_pas_certifiee(self):
        privee = pki.generateKeyPairBytes(algorithm="EC")[0]
        ca = pki.createSelfSignedRootCertFromBytes(
            private_key_pem=privee, pseudo="CA", company="ACME", city="", region="",
            country_code="TG", email="", valid_days=30)
        for nom, taille in (("ML-DSA-44", 14), ("ML-DSA-65", 14), ("ML-DSA-65", 1951),
                            ("ML-DSA-87", 1952), ("Falcon-512", 0), ("SLH-DSA-SHA2-128f", 31)):
            fausse = pqc._b64_pem("PUBLIC KEY", pqc._spki_der(nom, b"k" * taille))
            with self.subTest(algorithme=nom, octets=taille), \
                    self.assertRaisesRegex(pki.PublicKeyLoadError, f"{taille} octets"):
                pki.createSignedCertHybrid(
                    fausse, **SUJET, ca_private_key_pem=privee, ca_cert_pem=ca)

    def test_une_cle_annoncee_sure_est_une_vraie_cle(self):
        cle = pki.generateKeyPairPQC("ML-DSA-65")
        self.assertIs(cle.is_experimental, False)
        self.assertIsInstance(serialization.load_pem_public_key(cle.public_key_pem),
                              mldsa.MLDSA65PublicKey)

    def test_importer_ne_charge_pas_liboqs_python(self):
        """Sans la bibliothèque C, `import oqs` la télécharge, la compile, puis peut quitter."""
        with TemporaryDirectory() as dossier:
            Path(dossier, "oqs.py").write_text(
                "import pathlib\npathlib.Path(__file__).with_name('trace').touch()\n"
                "raise SystemExit(1)\n", encoding="utf-8")
            chemins = [dossier, str(Path(pki.__file__).parent.parent)]
            env = {**os.environ, "PYTHONPATH": os.pathsep.join(chemins)}
            fini = subprocess.run(
                [sys.executable, "-c", "import cheetahpki as p; p.generateKeyPairPQC()"],
                env=env, cwd=dossier, capture_output=True, text=True)
            self.assertEqual(fini.returncode, 0, fini.stderr)
            self.assertFalse(Path(dossier, "trace").exists())

    def test_le_nom_de_l_algorithme_est_protege_par_le_mot_de_passe(self):
        pem = pki.generateKeyPairPQC("ML-DSA-65", MDP).private_key_pem
        etiquette, der = pqc._pem_to_der(pem, "PQC ENCRYPTED PRIVATE KEY")
        self.assertEqual(der.count(b"ML-DSA-65"), 1)
        modifie = pqc._b64_pem(etiquette, der.replace(b"ML-DSA-65", b"ML-DSA-87"))
        with self.assertRaises(pki.PrivateKeyLoadError):
            pki.load_pqc_private_key_pem(modifie, MDP)


if __name__ == "__main__":
    unittest.main()
