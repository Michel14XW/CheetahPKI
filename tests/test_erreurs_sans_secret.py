"""Aucune erreur ne recopie la clé privée reçue, quelle que soit la façon de se tromper."""
import logging
import os
import tempfile
import traceback
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cheetahpki as pki
from cheetahpki import pqc

SUJET = dict(pseudo="alice", company="ACME", department="", city="", region="",
             country_code="TG", email="", valid_days=10)
RACINE = dict(pseudo="Racine", company="ACME", city="", region="", country_code="TG",
              email="", valid_days=30)


def pem_abimes(pem):
    """Formes rencontrées en vrai : variable d'environnement, copier-coller partiel."""
    texte = pem.decode()
    premiere = texte.splitlines()[1]
    entete_cassee = texte.replace("PRIVATE KEY-----\n", "PRIVATE KEY\n", 1)
    return {
        "une ligne": texte.replace("\n", ""),
        "une ligne, espaces": texte.replace("\n", " "),
        "\\n en toutes lettres": texte.replace("\n", "\\n"),
        "en-tête cassé": entete_cassee,
        "en-tête cassé puis autre bloc":
            entete_cassee + "-----BEGIN X-----\nAAAA\n-----END X-----\n",
        "clé dans la ligne END": texte.replace("END PRIVATE KEY", "END " + premiere),
        "corps abîmé": texte.replace(premiere, premiere[:20] + "!" + premiere[20:]),
        "corps tronqué": texte.replace(premiere, premiere[:-5]),
        "intact": texte,
    }


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.privee, cls.publique = pki.generateKeyPairBytes(algorithm="EC")
        cls.ca = pki.createSelfSignedRootCertFromBytes(private_key_pem=cls.privee, **RACINE)
        cls.privee_pqc = pqc._b64_pem("PRIVATE KEY", pqc._pkcs8_der("ML-DSA-65", os.urandom(200)))

    def verifier(self, fonction, argument, cle):
        """Ni le message ni la trace ne contiennent un morceau de la clé."""
        try:
            fonction(argument)
        except Exception:
            trace = traceback.format_exc()
        else:
            return
        corps = "".join(cle.decode().splitlines()[1:-1])
        for debut in range(0, len(corps) - 12, 4):
            self.assertNotIn(corps[debut:debut + 12], trace)


class EnMemoire(Base):
    def fonctions(self):
        commun = dict(SUJET, ca_cert_pem=self.ca, ca_private_key_pem=self.privee)
        certifier = pki.createSignedCertFromBytes
        inter = pki.createSignedInterCertFromBytes
        hybride = pki.createSignedCertHybrid
        return {
            "racine": lambda p: pki.createSelfSignedRootCertFromBytes(private_key_pem=p, **RACINE),
            "cert, clé de CA": lambda p: certifier(
                self.publique, **{**commun, "ca_private_key_pem": p}),
            "cert, certificat de CA": lambda p: certifier(
                self.publique, **{**commun, "ca_cert_pem": p}),
            "cert, clé publique": lambda p: certifier(p, **commun),
            "inter, clé de CA": lambda p: inter(
                self.publique, **{**commun, "ca_private_key_pem": p}),
            "inter, certificat de CA": lambda p: inter(
                self.publique, **{**commun, "ca_cert_pem": p}),
            "inter, clé publique": lambda p: inter(p, **commun),
            "hybride, clé de CA": lambda p: hybride(
                self.publique, **{**commun, "ca_private_key_pem": p}),
            "hybride, certificat de CA": lambda p: hybride(
                self.publique, **{**commun, "ca_cert_pem": p}),
            "hybride, clé publique": lambda p: hybride(p, **commun),
            "PQC, clé de CA": lambda p: pki.createSignedCertPQC(
                self.publique, **SUJET, ca_private_key_pem=p, ca_subject={}),
            "PQC, relecture privée": pki.load_pqc_private_key_pem,
            "PQC, relecture publique": pki.load_pqc_public_key_pem,
            "OCSP": lambda p: pki.checkOCSPStatus(p, self.ca, "http://127.0.0.1:9/"),
            "OCSP, CA": lambda p: pki.checkOCSPStatus(self.ca, p, "http://127.0.0.1:9/"),
            "OCSP, répondeur": lambda p: pki.checkOCSPStatus(
                self.ca, self.ca, "http://127.0.0.1:9/", responder_cert_pem=p),
            "empreinte de clé": pki.getPublicKeyFingerprintFromBytes,
            "empreinte de certificat": pki.getCertificateFingerprintFromBytes,
            "propriétaire": pki.get_owner_from_bytes,
        }

    def test_aucun_morceau_de_cle_dans_les_erreurs(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        for cle in (self.privee, self.privee_pqc):
            for forme, texte in pem_abimes(cle).items():
                for nom, fonction in self.fonctions().items():
                    with self.subTest(fonction=nom, forme=forme):
                        self.verifier(fonction, texte.encode(), cle)

    def test_cle_mal_etiquetee(self):
        """Format SEC1 sous l'en-tête PKCS8 : l'« OID » lu était un morceau de la clé."""
        cle = serialization.load_pem_private_key(self.privee, None)
        sec1 = cle.private_bytes(serialization.Encoding.DER,
                                 serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())
        with self.assertRaises(pki.PrivateKeyLoadError) as erreur:
            pki.load_pqc_private_key_pem(pqc._b64_pem("PRIVATE KEY", sec1))
        self.assertNotRegex(str(erreur.exception), r"\d\.\d")

    def test_les_motifs_restent_utiles(self):
        chiffree = pki.generateKeyPairBytes(algorithm="EC", private_key_password="mdp")[0]
        for cle, mot_de_passe, motif in (
            (chiffree, None, "mot de passe requis"),
            (chiffree, "faux", "mot de passe incorrect"),
            (self.privee, "mdp", "n'est pas chiffrée"),
            (self.publique, None, "pas du type attendu"),
            (b"n'importe quoi", None, "PEM mal formé"),
        ):
            with self.subTest(motif=motif), self.assertRaisesRegex(pki.PrivateKeyLoadError, motif):
                pki.createSelfSignedRootCertFromBytes(
                    private_key_pem=cle, key_password=mot_de_passe, **RACINE)

    def test_pem_sur_une_ligne_accepte(self):
        """`cryptography` l'accepte ; les clés post-quantiques aussi, désormais."""
        une_ligne = self.privee_pqc.replace(b"\n", b"")
        self.assertEqual(pki.load_pqc_private_key_pem(une_ligne),
                         pki.load_pqc_private_key_pem(self.privee_pqc))
        for emettre in (pki.createSignedCertHybrid, pki.createSignedCertFromBytes):
            cert = emettre(self.publique, **SUJET, ca_cert_pem=self.ca,
                           ca_private_key_pem=self.privee.replace(b"\n", b""))
            x509.load_pem_x509_certificate(cert).verify_directly_issued_by(
                x509.load_pem_x509_certificate(self.ca))

    def test_corps_non_base64_refuse(self):
        lignes = self.privee_pqc.decode().splitlines()
        lignes[1] = lignes[1][:10] + "!" + lignes[1][10:]
        with self.assertRaises(pki.PrivateKeyLoadError):
            pki.load_pqc_private_key_pem("\n".join(lignes).encode())


class ParChemin(Base):
    """Le contenu de la clé donné à la place du chemin du fichier."""

    def test_pem_donne_comme_chemin(self):
        with tempfile.TemporaryDirectory() as d:
            ca, publique = os.path.join(d, "ca.pem"), os.path.join(d, "pub.pem")
            for chemin, contenu in ((ca, self.ca), (publique, self.publique)):
                with open(chemin, "wb") as f:
                    f.write(contenu)
            commun = dict(SUJET, ca_cert_path=ca, output_folder=d)
            fonctions = {
                "racine": lambda p: pki.createSelfSignedRootCert(
                    private_key_path=p, output_folder=d, **RACINE),
                "cert": lambda p: pki.createSignedCert(
                    publique, ca_private_key_path=p, **commun),
                "inter": lambda p: pki.createSignedInterCert(
                    publique, ca_private_key_path=p, **commun),
                "CRL": lambda p: pki.generateCRL(ca, p, [], 1, output_folder=d),
                "CRL, certificat": lambda p: pki.generateCRL(p, p, [], 1, output_folder=d),
                "révocation": lambda p: pki.revokeCert(
                    ca, p, 1, 1, existing_crl_path=p, output_folder=d),
                "validité": pki.checkCertValidity,
                "informations": pki.getCertificateInfo,
                "propriétaire": pki.get_owner,
                "empreinte de clé": pki.getPublicKeyFingerprint,
                "empreinte de certificat": pki.getCertificateFingerprint,
                "demande": pki.parseCsr,
            }
            for forme in ("intact", "une ligne"):
                for nom, fonction in fonctions.items():
                    with self.subTest(fonction=nom, forme=forme):
                        self.verifier(fonction, pem_abimes(self.privee)[forme], self.privee)

    def test_fichier_absent_types_inchanges(self):
        absent = os.path.join(tempfile.gettempdir(), "absent-de-test.pem")
        for fonction, erreur in (
            (pki.checkCertValidity, pki.CertificateFileNotFoundError),
            (pki.getCertificateInfo, pki.CertificateFileNotFoundError),
            (pki.get_owner, FileNotFoundError),
            (pki.parseCsr, FileNotFoundError),
        ):
            with self.subTest(fonction=fonction.__name__), \
                    self.assertRaisesRegex(erreur, "absent-de-test"):
                fonction(absent)


if __name__ == "__main__":
    unittest.main()
