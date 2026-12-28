"""Certificats écrits sur disque : nom tiré de `pseudo` sans chemin, rien d'écrasé."""
import errno
import os
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509

import cheetahpki as pki
from temporaire import TemporaryDirectory

SUJET = dict(company="ACME", department="", city="", region="", country_code="TG",
             email="", valid_days=10)
RACINE = dict(pseudo="Racine", company="ACME", city="", region="", country_code="TG",
              email="", valid_days=30)


class CRL(unittest.TestCase):
    def setUp(self):
        temporaire = TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.racine = Path(temporaire.name)
        privee = pki.generateKeyPairBytes(algorithm="EC")[0]
        (self.racine / "ca.key").write_bytes(privee)
        (self.racine / "ca.pem").write_bytes(
            pki.createSelfSignedRootCertFromBytes(private_key_pem=privee, **RACINE))
        self.sortie = self.racine / "crl"
        self.sortie.mkdir()

    def emettre(self, numero):
        return Path(pki.generateCRL(str(self.racine / "ca.pem"), str(self.racine / "ca.key"), [],
                                    numero, output_folder=str(self.sortie),
                                    output_filename="ca")[0])

    def numero(self, chemin):
        crl = x509.load_pem_x509_crl(chemin.read_bytes())
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number

    def test_ecriture_ratee_garde_la_crl_precedente(self):
        chemin = self.emettre(1)
        with mock.patch("os.fsync", side_effect=OSError(errno.ENOSPC, "disque plein")), \
                mock.patch("os.replace", side_effect=OSError(errno.ENOSPC, "disque plein")), \
                self.assertRaisesRegex(pki.CertificateSaveError, "disque plein"):
            self.emettre(2)
        self.assertEqual(self.numero(chemin), 1)
        self.assertEqual(os.listdir(self.sortie), ["ca.pem"])
        self.assertEqual(self.numero(self.emettre(2)), 2)  # toujours remplacée sans le demander

    @unittest.skipIf(os.name == "nt", "droits POSIX")
    def test_droits_de_la_crl_gardes(self):
        """Lue par un serveur web, elle doit le rester quel que soit l'umask."""
        self.emettre(1).chmod(0o644)
        self.addCleanup(os.umask, os.umask(0o077))
        self.assertEqual(self.emettre(2).stat().st_mode & 0o777, 0o644)

    @unittest.skipIf(os.name == "nt", "lien symbolique : droit particulier sous Windows")
    def test_lien_symbolique_non_suivi(self):
        cible = self.racine / "ailleurs"
        cible.write_bytes(b"intact")
        (self.sortie / "ca.pem").symlink_to(cible)
        chemin = self.emettre(1)
        self.assertEqual(cible.read_bytes(), b"intact")
        self.assertFalse(chemin.is_symlink())
        self.assertEqual(self.numero(chemin), 1)


class Certificats(unittest.TestCase):
    def setUp(self):
        temporaire = TemporaryDirectory()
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

    def test_pseudo_trompeur_a_l_affichage(self):
        """`facture-<sens inversé>gpj.exe` s'affiche « facture-exe.jpg »."""
        for caractere in ("\u202e\u2066\u200f\u2028\x85\u2044\u2215\uff0f\uff3c\uff1a"  # sens, barres
                          "\u200b\u200d\u2060\ufeff\u00ad\u3164\u2800\ufe0f\U000e0041"  # invisibles
                          "\u2571\u2572\u27cb\u27cd"):
            pseudo = f"facture-{caractere}gpj"
            with self.subTest(caractere=f"U+{ord(caractere):04X}"):
                with self.assertRaisesRegex(ValueError, "trompeur.*output_filename"):
                    self.emettre(pki.createSignedCert, pseudo)
        chemin = self.emettre(pki.createSignedCert, "a\u2215b", output_filename="choisi")
        self.assertEqual(pki.get_owner(chemin), "a\u2215b")

    def test_pseudo_libre_quand_le_nom_du_fichier_est_donne(self):
        chemin = self.emettre(pki.createSignedCert, "HTTP/www.acme.tg", output_filename="www")
        self.assertEqual(Path(chemin), self.sortie / "www.pem")
        self.assertEqual(pki.get_owner(chemin), "HTTP/www.acme.tg")

    def test_noms_courants_acceptes(self):
        for pseudo in ("www.acme.tg", "Élodie N'Guessan", "ACME (Test) & Cie", "a@b.tg", "a..b",
                       "Ɛɖem Kɔku", "محمد", "李雷"):
            with self.subTest(pseudo=pseudo):
                chemin = self.emettre(pki.createSignedCert, pseudo)
                self.assertEqual(Path(chemin), self.sortie / f"{pseudo}_certificate.pem")

    @unittest.skipIf(os.name == "nt", "« * » interdit dans un nom de fichier Windows")
    def test_certificat_generique(self):
        self.assertTrue(os.path.exists(self.emettre(pki.createSignedCert, "*.acme.tg")))

    @unittest.skipUnless(os.name == "nt", "« * » accepté ailleurs que sous Windows")
    def test_nom_impossible_sous_windows_refuse_avant_de_signer(self):
        """Un certificat signé puis perdu existe pour la CA, mais personne ne l'a."""
        signer = "cryptography.x509.CertificateBuilder.sign"
        for fonction in (pki.createSignedCert, pki.createSignedInterCert):
            for pseudo, options, attendue in (
                ("*.acme.tg", {}, ValueError),
                ('a"b', {}, ValueError),
                ("alice", {"output_filename": "*.acme.tg"}, pki.CertificateSaveError),
            ):
                with self.subTest(fonction=fonction.__name__, pseudo=pseudo), \
                        mock.patch(signer) as signature, \
                        self.assertRaisesRegex(attendue, "output_filename"):
                    self.emettre(fonction, pseudo, **options)
                signature.assert_not_called()
            chemin = self.emettre(fonction, "*.acme.tg", output_filename=fonction.__name__)
            self.assertEqual(pki.get_owner(chemin), "*.acme.tg")

    def test_certificat_signe_rendu_si_l_ecriture_echoue(self):
        """Dossier impossible ou nom trop long : la CA a signé, le certificat n'est pas perdu."""
        fichier = self.racine / "fichier"
        fichier.write_bytes(b"")
        self.sortie = fichier / "sous-dossier"
        privee = self.cle.read_bytes()

        def racine(**options):
            return pki.createSelfSignedRootCert(
                private_key_path=str(self.cle), output_folder=str(self.sortie), **RACINE, **options)

        for dossier, options in ((fichier / "sous-dossier", {}),
                                 (self.racine, {"output_filename": "x" * 300})):
            self.sortie = dossier
            for nom, emettre in (
                ("racine", lambda: racine(**{"output_filename": "racine", **options})),
                ("inter", lambda: self.emettre(pki.createSignedInterCert, **options)),
                ("final", lambda: self.emettre(pki.createSignedCert, **options)),
            ):
                with self.subTest(certificat=nom, **options):
                    with self.assertRaisesRegex(pki.CertificateSaveError,
                                                "certificate_pem") as erreur:
                        emettre()
                    pem = erreur.exception.certificate_pem
                    x509.load_pem_x509_certificate(pem).verify_directly_issued_by(
                        x509.load_pem_x509_certificate(self.ca.read_bytes() if nom != "racine"
                                                       else pem))
                    self.assertNotIn(privee.splitlines()[1], pem)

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
