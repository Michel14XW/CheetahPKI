"""Chaque fonction publique avec seulement ses paramètres obligatoires, et des champs vides."""
import inspect
import os
import unittest
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import cheetahpki as pki
from repondeur_ocsp import Pki, pem, repondeur, reponse
from temporaire import TemporaryDirectory

VIDES = dict(city="", region="", country_code="", email="", valid_days=10)
SUJET = dict(pseudo="a", company="ACME", department="", **VIDES)


class OptionsAbsentes(unittest.TestCase):
    def setUp(self):
        dossier = TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(dossier.name)  # plusieurs fonctions écrivent par défaut dans le dossier courant
        silence = warnings.catch_warnings()
        silence.__enter__()
        self.addCleanup(silence.__exit__, None, None, None)
        warnings.simplefilter("ignore")

    def test_sans_nom_commun(self):
        """`get_owner` levait `IndexError` : certificats de site récents, racines anciennes."""
        cle = ec.generate_private_key(ec.SECP256R1())
        nom = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "ACME")])
        for sujet in (nom, x509.Name([])):
            cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(nom)
                    .public_key(cle.public_key()).serial_number(1)
                    .not_valid_before(Pki("EC").final.not_valid_before_utc)
                    .not_valid_after(Pki("EC").final.not_valid_after_utc)
                    .sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
            Path("cert.pem").write_bytes(cert)
            self.assertEqual(pki.get_owner_from_bytes(cert), "")
            self.assertEqual(pki.get_owner("cert.pem"), "")
            self.assertEqual(pki.getCertificateInfo("cert.pem")["common_name"], "")

    def test_demande_sans_noms_alternatifs(self):
        """`generateCsr` levait `ValueError` sans `alt_names` ni `ip_addresses`."""
        cle = ec.generate_private_key(ec.SECP256R1())
        for options, dns, ips in (({}, [], []), (dict(alt_names=[], ip_addresses=[]), [], []),
                                  (dict(alt_names=["a.test"]), ["a.test"], []),
                                  (dict(ip_addresses=["192.0.2.1"]), [], ["192.0.2.1"])):
            with self.subTest(options=options):
                demande = pki.generateCsr(cle, "TG", "Kara", "Kara", "ACME", "a.test", **options)
                self.assertTrue(x509.load_pem_x509_csr(demande).is_signature_valid)
                Path("a.csr").write_bytes(demande)
                lue = pki.parseCsr("a.csr")
                self.assertEqual((lue["alt_names"], lue["ip_addresses"], lue["email"]),
                                 (dns, ips, None))

    def test_adresse_e_mail_d_une_demande(self):
        """`parseCsr` ne regardait que le sujet, où la RFC 5280 déconseille l'e-mail."""
        cle = ec.generate_private_key(ec.SECP256R1())
        attribut = x509.NameAttribute(x509.NameOID.EMAIL_ADDRESS, "sujet@exemple.test")
        san = x509.SubjectAlternativeName([
            x509.RFC822Name("un@exemple.test"), x509.RFC822Name("deux@exemple.test")])
        for sujet, extension, attendu in (([], san, "un@exemple.test"),
                                          ([attribut], san, "sujet@exemple.test"),
                                          ([attribut], None, "sujet@exemple.test"),
                                          ([], None, None)):
            demande = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(sujet))
            if extension:
                demande = demande.add_extension(extension, False)
            Path("a.csr").write_bytes(demande.sign(cle, hashes.SHA256()).public_bytes(
                serialization.Encoding.PEM))
            with self.subTest(sujet=bool(sujet), san=bool(extension)):
                self.assertEqual(pki.parseCsr("a.csr")["email"], attendu)

    def test_toutes_les_fonctions_publiques(self):
        """Une nouvelle fonction doit être ajoutée ici."""
        privee, publique = pki.generateKeyPairBytes()
        ca = pki.createSelfSignedRootCertFromBytes("CA", "ACME", private_key_pem=privee, **VIDES)
        cle_pqc = pki.generateKeyPairPQC()
        for nom, contenu in (("ca.key", privee), ("ca.pem", ca), ("pub.pem", publique)):
            Path(nom).write_bytes(contenu)
        cle = serialization.load_pem_private_key(privee, None)
        Path("a.csr").write_bytes(pki.generateCsr(cle, "TG", "Kara", "Kara", "ACME", "a"))
        octets = dict(ca_private_key_pem=privee, ca_cert_pem=ca)
        fichiers = dict(ca_private_key_path="ca.key", ca_cert_path="ca.pem", public_key_path="pub.pem")
        p = Pki("EC")
        appels = {
            "generateKeyPair": lambda: pki.generateKeyPair("alice"),
            "generateKeyPairBytes": pki.generateKeyPairBytes,
            "generateKeyPairBytesEx": pki.generateKeyPairBytesEx,
            "generateKeyPairPQC": pki.generateKeyPairPQC,
            "createSelfSignedRootCert": lambda: pki.createSelfSignedRootCert(
                "racine", "ACME", private_key_path="ca.key", **VIDES),
            "createSelfSignedRootCertFromBytes": lambda: ca,
            "createSignedCert": lambda: pki.createSignedCert(**SUJET, **fichiers),
            "createSignedCertFromBytes": lambda: pki.createSignedCertFromBytes(
                publique, **SUJET, **octets),
            "createSignedInterCert": lambda: pki.createSignedInterCert(
                **{**SUJET, "pseudo": "inter"}, **fichiers),
            "createSignedInterCertFromBytes": lambda: pki.createSignedInterCertFromBytes(
                publique, **SUJET, **octets),
            "createSignedCertHybrid": lambda: pki.createSignedCertHybrid(publique, **SUJET, **octets),
            "createSignedCertPQC": lambda: pki.createSignedCertPQC(
                publique, **SUJET, ca_private_key_pem=cle_pqc.private_key_pem, ca_subject={}),
            "generateCsr": lambda: Path("a.csr").read_bytes(),
            "parseCsr": lambda: pki.parseCsr("a.csr"),
            "generateCRL": lambda: pki.generateCRL("ca.pem", "ca.key", [], 1),
            "revokeCert": lambda: pki.revokeCert("ca.pem", "ca.key", 7, 2),
            "checkCertValidity": lambda: pki.checkCertValidity("ca.pem"),
            "getCertificateInfo": lambda: pki.getCertificateInfo("ca.pem"),
            "getCertificateFingerprint": lambda: pki.getCertificateFingerprint("ca.pem"),
            "getCertificateFingerprintFromBytes":
                lambda: pki.getCertificateFingerprintFromBytes(ca),
            "getPublicKeyFingerprint": lambda: pki.getPublicKeyFingerprint("pub.pem"),
            "getPublicKeyFingerprintFromBytes":
                lambda: pki.getPublicKeyFingerprintFromBytes(publique),
            "list_pqc_algorithms": pki.list_pqc_algorithms,
            "resolve_pqc_algorithm": lambda: pki.resolve_pqc_algorithm("ML-DSA-65"),
            "is_pqc_algorithm": lambda: pki.is_pqc_algorithm("ML-DSA-65"),
            "load_pqc_public_key_pem": lambda: pki.load_pqc_public_key_pem(cle_pqc.public_key_pem),
            "load_pqc_private_key_pem":
                lambda: pki.load_pqc_private_key_pem(cle_pqc.private_key_pem),
            "certificate_profile_kwargs": lambda: pki.certificate_profile_kwargs("tls_server"),
            "merge_extensions": lambda: pki.merge_extensions(
                [(x509.BasicConstraints(False, None), True)], None),
            "is_valid_email": lambda: pki.is_valid_email("a@exemple.test"),
        }
        for champ in ("owner", "serial_number", "validity_start", "validity_end"):
            appels[f"get_{champ}"] = lambda c=champ: getattr(pki, f"get_{c}")("ca.pem")
            appels[f"get_{champ}_from_bytes"] = lambda c=champ: getattr(
                pki, f"get_{c}_from_bytes")(ca)
        der = reponse(p.final, p.ca, p.cle, p.ca)
        with repondeur(lambda requete: der) as url:
            appels["checkOCSPStatus"] = lambda: pki.checkOCSPStatus(pem(p.final), pem(p.ca), url)
            publiques = {n for n in pki.__all__ if inspect.isfunction(getattr(pki, n))}
            self.assertEqual(set(appels), publiques)
            for nom, appel in appels.items():
                with self.subTest(fonction=nom):
                    self.assertTrue(appel())


if __name__ == "__main__":
    unittest.main()
