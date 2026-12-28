"""L'identifiant de clé (SKI) de la CA se retrouve dans ce qu'elle signe, d'où qu'elle vienne."""
import datetime
import hashlib
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

import cheetahpki as pki
from temporaire import TemporaryDirectory

SUJET = dict(company="ACME", department="", city="", region="", country_code="TG", email="",
             valid_days=10)
CLES = {"RSA": dict(key_size=2048), "EC": dict(algorithm="EC"),
        "Ed25519": dict(algorithm="Ed25519"), "ML-DSA-65": None}
# Aucun, SHA-256 raccourci (RFC 7093), SHA-256 entier, un numéro.
SKI = {"absent": None, "sha256-20": lambda k: hashlib.sha256(k).digest()[:20],
       "sha256": lambda k: hashlib.sha256(k).digest(), "court": lambda k: b"\x07"}


def paire(nom):
    if CLES[nom]:
        return pki.generateKeyPairBytes(**CLES[nom])
    cle = pki.generateKeyPairPQC(nom)
    return cle.private_key_pem, cle.public_key_pem


def autre_logiciel(cn, privee, ski, emetteur=None, cle_emetteur=None):
    """CA dont l'identifiant de clé n'est pas calculé comme ici."""
    cle = serialization.load_pem_private_key(privee, None)
    signe_avec = serialization.load_pem_private_key(cle_emetteur or privee, None)
    nom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    debut = datetime.datetime.now(datetime.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(nom).public_key(cle.public_key())
          .issuer_name(emetteur.subject if emetteur else nom)
          .serial_number(x509.random_serial_number())
          .not_valid_before(debut).not_valid_after(debut + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(True, None), True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False),
                         True))
    if ski:
        brute = cle.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        ca = ca.add_extension(x509.SubjectKeyIdentifier(ski(brute)), False)
    if emetteur:
        ca = ca.add_extension(x509.AuthorityKeyIdentifier(identifiant(emetteur), None, None), False)
    sans_hachage = isinstance(signe_avec, (ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey))
    return ca.sign(signe_avec, None if sans_hachage else hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM)


def identifiant(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return None


def identifiant_emetteur(objet):
    return objet.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value


def version_openssl():
    if not shutil.which("openssl"):
        return (0, 0)
    texte = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    trouve = re.match(r"OpenSSL (\d+)\.(\d+)", texte)
    return tuple(map(int, trouve.groups())) if trouve else (0, 0)


class IdentifiantDeLaCA(unittest.TestCase):
    def setUp(self):
        dossier = TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)

    def ecrire(self, nom, contenu):
        (self.dossier / nom).write_bytes(contenu)
        return str(self.dossier / nom)

    def tout_signer(self, privee, ca, sujet):
        """{fonction: PEM} pour toutes celles qui signent avec le certificat d'une CA."""
        octets = dict(SUJET, ca_private_key_pem=privee, ca_cert_pem=ca)
        fichiers = dict(SUJET, ca_private_key_path=self.ecrire("ca.key", privee),
                        ca_cert_path=self.ecrire("ca.crt", ca), overwrite=True,
                        public_key_path=self.ecrire("sujet.pem", sujet),
                        output_folder=str(self.dossier))
        lire = lambda chemin: Path(chemin).read_bytes()
        crl = dict(output_folder=str(self.dossier))
        acces = (fichiers["ca_cert_path"], fichiers["ca_private_key_path"])
        signes = {
            "createSignedCertFromBytes": pki.createSignedCertFromBytes(sujet, "a", **octets),
            "createSignedInterCertFromBytes": pki.createSignedInterCertFromBytes(
                sujet, "b", **octets),
            "createSignedCertHybrid": pki.createSignedCertHybrid(sujet, "c", **octets),
            "generateCRL": lire(pki.generateCRL(*acces, [], 1, **crl)[0]),
            "revokeCert": lire(pki.revokeCert(*acces, 42, 2, **crl)[0]),
        }
        pki.createSignedCert(pseudo="d", output_filename="d.pem", **fichiers)
        pki.createSignedInterCert(pseudo="e", output_filename="e.pem", **fichiers)
        signes["createSignedCert"] = lire(self.dossier / "d.pem")
        signes["createSignedInterCert"] = lire(self.dossier / "e.pem")
        return signes

    def test_identifiant_repris_du_certificat(self):
        for nom in CLES:
            sujet = paire(nom)[1]
            for cas, ski in SKI.items():
                privee = paire(nom)[0]
                ca = autre_logiciel("Autre CA", privee, ski)
                lue = x509.load_pem_x509_certificate(ca)
                attendu = (x509.AuthorityKeyIdentifier(identifiant(lue), None, None) if ski else
                           x509.AuthorityKeyIdentifier.from_issuer_public_key(lue.public_key()))
                for fonction, pem in self.tout_signer(privee, ca, sujet).items():
                    lire = (x509.load_pem_x509_crl if b"X509 CRL" in pem
                            else x509.load_pem_x509_certificate)
                    with self.subTest(cle=nom, ski=cas, fonction=fonction):
                        self.assertEqual(identifiant_emetteur(lire(pem)), attendu)

    def test_ca_de_cheetahpki_inchangee(self):
        """Même identifiant qu'avant : celui que `cryptography` calcule."""
        for nom in CLES:
            privee, sujet = paire(nom)
            ca = pki.createSelfSignedRootCertFromBytes(
                pseudo="CA", private_key_pem=privee,
                **{k: v for k, v in SUJET.items() if k != "department"})
            cle = x509.load_pem_x509_certificate(ca).public_key()
            for fonction, pem in self.tout_signer(privee, ca, sujet).items():
                lire = (x509.load_pem_x509_crl if b"X509 CRL" in pem
                        else x509.load_pem_x509_certificate)
                with self.subTest(cle=nom, fonction=fonction):
                    self.assertEqual(identifiant_emetteur(lire(pem)),
                                     x509.AuthorityKeyIdentifier.from_issuer_public_key(cle))

    @unittest.skipUnless(shutil.which("openssl"), "openssl absent")
    def test_chaine_et_crl_verifiees_par_openssl(self):
        """Racine et intermédiaire d'un autre logiciel ; certificats et CRL signés ici."""
        for nom in CLES:
            if nom.startswith("ML-DSA") and version_openssl() < (3, 5):
                continue
            for cas, ski in SKI.items():
                racine, inter = paire(nom)[0], paire(nom)[0]
                ca = autre_logiciel("Racine", racine, ski)
                ca_inter = autre_logiciel("Inter", inter, ski, x509.load_pem_x509_certificate(ca),
                                          racine) if ski else None
                self.ecrire("racine.pem", ca)
                if ca_inter:
                    self.ecrire("inter.pem", ca_inter)
                emetteurs = [("racine", racine, ca)] + [("inter", inter, ca_inter)] * bool(ca_inter)
                for emetteur, privee, cert_ca in emetteurs:
                    signes = self.tout_signer(privee, cert_ca, paire(nom)[1])
                    crl = self.ecrire("liste.pem", signes.pop("generateCRL"))
                    signes.pop("revokeCert")
                    for fonction, pem in signes.items():
                        self.ecrire("cert.pem", pem)
                        commande = ["openssl", "verify", "-crl_check", "-CRLfile", crl, "-CAfile",
                                    "racine.pem"]
                        # Sans identifiant, la CA n'est pas conforme : contrôle non strict.
                        commande += ["-x509_strict"] * bool(ski)
                        commande += ["-untrusted", "inter.pem"] * (emetteur == "inter")
                        with self.subTest(cle=nom, ski=cas, emetteur=emetteur, fonction=fonction):
                            fini = subprocess.run([*commande, "cert.pem"], cwd=self.dossier,
                                                  capture_output=True, text=True)
                            self.assertEqual(fini.returncode, 0, fini.stdout + fini.stderr)


if __name__ == "__main__":
    unittest.main()
