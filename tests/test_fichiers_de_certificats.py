"""Certificats écrits sur disque : nom tiré de `pseudo` sans chemin, rien d'écrasé."""
import os
import tempfile
import unittest
from pathlib import Path

import cheetahpki as pki

SUJET = dict(company="ACME", department="", city="", region="", country_code="TG",
             email="", valid_days=10)
RACINE = dict(pseudo="Racine", company="ACME", city="", region="", country_code="TG",
              email="", valid_days=30)


class Certificats(unittest.TestCase):
    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.racine = Path(temporaire.name)
        self.sortie = self.racine / "certificats"
        (self.racine / "ca").mkdir()
        privee, publique = pki.generateKeyPairBytes(algorithm="EC")
        self.cle, self.pub, self.ca = (self.racine / "ca" / n
                                       for n in ("ca.key", "pub.pem", "inter_certificate.pem"))
        self.cle.write_bytes(privee)
        self.pub.write_bytes(publique)
        self.ca.write_bytes(pki.createSelfSignedRootCertFromBytes(private_key_pem=privee, **RACINE))

    def emettre(self, fonction, pseudo="alice", **options):
        return fonction(str(self.pub), pseudo=pseudo, **SUJET,
                        ca_private_key_path=str(self.cle), ca_cert_path=str(self.ca),
                        output_folder=str(self.sortie), **options)

    def fichiers(self):
        return {str(p.relative_to(self.racine)): p.read_bytes()
                for p in self.racine.rglob("*") if p.is_file()}

    def test_pseudo_contenant_un_chemin(self):
        """`../ca/inter` remplaçait le certificat de la CA intermédiaire."""
        avant = self.fichiers()
        for fonction in (pki.createSignedCert, pki.createSignedInterCert):
            for pseudo in ("../ca/inter", "..\\ca\\inter", str(self.racine / "ca" / "inter"),
                           "C:inter", "a:flux", "a\nb", "a\0b"):
                with self.subTest(fonction=fonction.__name__, pseudo=pseudo), \
                        self.assertRaisesRegex(ValueError, "output_filename"):
                    self.emettre(fonction, pseudo, overwrite=True)
        self.assertEqual(self.fichiers(), avant)

    def test_pseudo_libre_quand_le_nom_du_fichier_est_donne(self):
        chemin = self.emettre(pki.createSignedCert, "HTTP/www.acme.tg", output_filename="www")
        self.assertEqual(Path(chemin), self.sortie / "www.pem")
        self.assertEqual(pki.get_owner(chemin), "HTTP/www.acme.tg")

    def test_noms_courants_acceptes(self):
        for pseudo in ("www.acme.tg", "Élodie N'Guessan", "ACME (Test) & Cie", "a@b.tg", "a..b"):
            with self.subTest(pseudo=pseudo):
                chemin = self.emettre(pki.createSignedCert, pseudo)
                self.assertEqual(Path(chemin), self.sortie / f"{pseudo}_certificate.pem")

    @unittest.skipIf(os.name == "nt", "« * » interdit dans un nom de fichier Windows")
    def test_certificat_generique(self):
        self.assertTrue(os.path.exists(self.emettre(pki.createSignedCert, "*.acme.tg")))

    def test_certificat_existant_jamais_ecrase_sans_le_demander(self):
        def racine(**options):
            return pki.createSelfSignedRootCert(
                private_key_path=str(self.cle), output_folder=str(self.sortie),
                output_filename="racine", **RACINE, **options)

        for nom, emettre in (
            ("racine", racine),
            ("inter", lambda **o: self.emettre(pki.createSignedInterCert, "inter", **o)),
            ("final", lambda **o: self.emettre(pki.createSignedCert, "final", **o)),
        ):
            with self.subTest(certificat=nom):
                chemin = Path(emettre())
                premier = chemin.read_bytes()
                with self.assertRaisesRegex(pki.CertificateSaveError,
                                            "existe déjà.*overwrite=True"):
                    emettre()
                self.assertEqual(chemin.read_bytes(), premier)
                self.assertEqual(Path(emettre(overwrite=True)), chemin)
                self.assertNotEqual(chemin.read_bytes(), premier)
        self.assertFalse([f for f in self.fichiers() if f.endswith(".tmp")])


if __name__ == "__main__":
    unittest.main()
