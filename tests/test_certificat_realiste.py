"""Chaque fonction de lecture, sur un certificat tel qu'on en trouve en production.

Noms DNS, IP, e-mail, accents, adresses OCSP et CRL : un certificat de test sans nom DNS
avait laissé passer une panne de `getCertificateInfo`.
"""
import datetime
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import cheetahpki as pki
from temporaire import TemporaryDirectory

DNS, IPS = ["www.exemple.test", "*.exemple.test"], ["192.0.2.7", "2001:db8::7"]
EMAIL = "alice@exemple.test"
OCSP, EMETTEUR, CRL = ("http://pki.exemple.test/ocsp", "http://pki.exemple.test/ca.crt",
                       "http://pki.exemple.test/ca.crl")
CLES = {"RSA": dict(key_size=2048), "EC": dict(algorithm="EC"),
        "Ed25519": dict(algorithm="Ed25519"), "ML-DSA-65": None}


def paire(nom):
    if CLES[nom] is None:
        cle = pki.generateKeyPairPQC(nom)
        return cle.private_key_pem, cle.public_key_pem
    return pki.generateKeyPairBytes(**CLES[nom])


class CertificatRealiste(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dossier = TemporaryDirectory()
        cls.addClassCleanup(dossier.cleanup)
        cls.dossier, cls.pems = Path(dossier.name), {}
        for nom in CLES:
            cle_ca, _ = paire(nom)
            ca = pki.createSelfSignedRootCertFromBytes(
                pseudo="Autorité", company="Société Générale d'Électricité", city="Kpalimé",
                region="Plateaux", country_code="TG", email="", valid_days=3650,
                private_key_pem=cle_ca)
            _, publique = paire(nom)
            cert = pki.createSignedCertFromBytes(
                public_key_pem=publique, pseudo="Alice Koffi-Mensah", company="Société, SARL",
                department="Études", city="Kpalimé", region="Plateaux", country_code="TG",
                email=EMAIL, valid_days=90, ca_private_key_pem=cle_ca, ca_cert_pem=ca,
                alt_names=DNS, ip_addresses=IPS, ocsp_url=OCSP, ca_issuers_url=EMETTEUR,
                crl_url=CRL)
            cls.pems[nom] = dict(cle_ca=cle_ca, ca=ca, publique=publique, cert=cert)
            for role, pem in cls.pems[nom].items():
                (cls.dossier / f"{nom}-{role}.pem").write_bytes(pem)

    def chaque(self):
        for nom, pems in self.pems.items():
            with self.subTest(cle=nom):
                yield (nom, pems, x509.load_pem_x509_certificate(pems["cert"]),
                       lambda role: str(self.dossier / f"{nom}-{role}.pem"))

    def test_getCertificateInfo(self):
        for nom, _, cert, chemin in self.chaque():
            infos = pki.getCertificateInfo(chemin("cert"))
            self.assertEqual(infos["san"], {"dns": DNS, "ip": IPS, "email": [EMAIL]})
            self.assertEqual(infos["aia"], {"ocsp_urls": [OCSP], "ca_issuers_urls": [EMETTEUR]})
            self.assertEqual(infos["crl_distribution_points"], [CRL])
            self.assertEqual(infos["common_name"], "Alice Koffi-Mensah")
            self.assertIn("Société\\, SARL", infos["subject_dn"])
            self.assertEqual(infos["serial_number_int"], cert.serial_number)
            self.assertEqual(infos["key_algorithm"], nom)
            self.assertEqual((infos["is_ca"], infos["is_expired"]), (False, False))
            self.assertTrue(infos["key_usage"]["digital_signature"])
            self.assertTrue(pki.getCertificateInfo(chemin("ca"))["is_ca"])

    def test_dates_numero_et_proprietaire(self):
        for _, pems, cert, chemin in self.chaque():
            for fonction, attendu in (
                    ("get_owner", "Alice Koffi-Mensah"), ("get_serial_number", cert.serial_number),
                    ("get_validity_start", cert.not_valid_before_utc),
                    ("get_validity_end", cert.not_valid_after_utc)):
                self.assertEqual(getattr(pki, fonction)(chemin("cert")), attendu)
                self.assertEqual(getattr(pki, fonction + "_from_bytes")(pems["cert"]), attendu)
            self.assertIn(pki.checkCertValidity(chemin("cert")), (89, 90))

    def test_empreintes(self):
        for _, pems, cert, chemin in self.chaque():
            attendue = cert.fingerprint(hashes.SHA256()).hex(":").upper()
            self.assertEqual(pki.getCertificateFingerprint(chemin("cert")), attendue)
            self.assertEqual(pki.getCertificateFingerprintFromBytes(pems["cert"]), attendue)
            cle = pki.getPublicKeyFingerprintFromBytes(pems["publique"])
            self.assertEqual(pki.getPublicKeyFingerprint(chemin("publique")), cle)
            self.assertEqual(
                pki.getCertificateInfo(chemin("cert"))["public_key_fingerprint_sha256"], cle)

    def test_demande_puis_certificat(self):
        """Ce que rend `parseCsr` doit pouvoir être donné à la signature."""
        for nom, pems, _, _ in self.chaque():
            privee, publique = paire(nom)
            fichier = self.dossier / f"{nom}.csr"
            fichier.write_bytes(pki.generateCsr(
                serialization.load_pem_private_key(privee, None), country="TG",
                state="Plateaux", city="Kpalimé", org="Société, SARL",
                common_name="www.exemple.test", alt_names=DNS, ip_addresses=IPS))
            lu = pki.parseCsr(str(fichier))
            self.assertEqual((lu["alt_names"], lu["ip_addresses"]), (DNS, IPS))
            self.assertEqual((lu["pseudo"], lu["company"], lu["city"]),
                             ("www.exemple.test", "Société, SARL", "Kpalimé"))
            cert = x509.load_pem_x509_certificate(pki.createSignedCertFromBytes(
                public_key_pem=publique, department="", valid_days=9,
                ca_private_key_pem=pems["cle_ca"], ca_cert_pem=pems["ca"],
                **{**lu, "email": lu["email"] or ""}))
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(san.get_values_for_type(x509.DNSName), DNS)

    def test_revocation_en_deux_fois(self):
        for nom, pems, cert, chemin in self.chaque():
            ca = x509.load_pem_x509_certificate(pems["ca"])
            sortie = dict(output_folder=str(self.dossier))
            un, _ = pki.generateCRL(
                chemin("ca"), chemin("cle_ca"),
                [pki.CRLRevocationEntry(cert.serial_number, datetime.datetime.now(
                    datetime.timezone.utc), "key_compromise")],
                crl_number=1, output_filename=f"{nom}-1", **sortie)
            deux, _ = pki.revokeCert(chemin("ca"), chemin("cle_ca"), serial_number=42,
                                     crl_number=2, existing_crl_path=un,
                                     output_filename=f"{nom}-2", **sortie)
            crl = x509.load_pem_x509_crl(Path(deux).read_bytes())
            self.assertTrue(crl.is_signature_valid(ca.public_key()))
            self.assertEqual({r.serial_number for r in crl}, {42, cert.serial_number})
            raison = crl.get_revoked_certificate_by_serial_number(
                cert.serial_number).extensions.get_extension_for_class(x509.CRLReason).value
            self.assertEqual(raison.reason, x509.ReasonFlags.key_compromise)

    def test_is_valid_email(self):
        for adresse, valide in ((EMAIL, True), ("sans-arobase", False), ("", False),
                                (None, False)):
            with self.subTest(adresse=adresse):
                self.assertIs(bool(pki.is_valid_email(adresse)), valide)


if __name__ == "__main__":
    unittest.main()
