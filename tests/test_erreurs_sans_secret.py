"""Aucune erreur ne recopie la clé privée reçue, quelle que soit la façon de se tromper."""
import base64
import logging
import os
import tempfile
import traceback
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cheetahpki as pki
from cheetahpki import pqc
from temporaire import TemporaryDirectory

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
        "sans BEGIN": texte.split("\n", 1)[1],
        "corps seul": "\n".join(texte.splitlines()[1:-1]),
        "corps seul, une ligne": "".join(texte.splitlines()[1:-1]),
        "PEM en base64": base64.b64encode(pem).decode(),
        "début du corps": "".join(texte.splitlines()[1:-1])[:120],
        "octet nul": texte.replace("BEGIN", "") + "\0",
        "caractère invalide": texte.replace("BEGIN", "") + "\ud800",
    }


def enchainees(erreur):
    """`erreur` et toutes celles qui y restent attachées, même masquées par `from None`."""
    vues, reste = [], [erreur]
    while reste:
        e = reste.pop()
        if e is not None and e not in vues:
            vues.append(e)
            reste += [e.__cause__, e.__context__]
    return vues


def tout_dire(erreur):
    """Tout ce qu'un journal ou un outil de suivi d'erreurs peut tirer de `erreur`."""
    textes = ["".join(traceback.format_exception(erreur))]
    for e in enchainees(erreur):
        # Le certificat signé est public ; il contient la clé publique, présente aussi dans
        # le PEM d'une clé privée EC.
        attributs = {nom: v for nom, v in vars(e).items() if nom != "certificate_pem"}
        textes += [str(e), repr(e), repr(e.args), repr(attributs)]
        textes += [repr(getattr(e, nom, None)) for nom in ("filename", "filename2", "object")]
    return "\n".join(textes)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.privee, cls.publique = pki.generateKeyPairBytes(algorithm="EC")
        cls.ca = pki.createSelfSignedRootCertFromBytes(private_key_pem=cls.privee, **RACINE)
        cls.privee_pqc = pqc._b64_pem("PRIVATE KEY", pqc._der_seq(
            pqc._der_int(0), pqc._algid(pqc.PQC_ALGORITHMS["ML-DSA-65"]["oid"]),
            pqc._der_octet(pqc._der_octet(os.urandom(200)))))

    def verifier(self, fonction, argument, cle):
        """Ni l'erreur ni celles qui y sont attachées ne contiennent un morceau de la clé."""
        try:
            fonction(argument)
        except Exception as erreur:
            dit = tout_dire(erreur)
        else:
            return
        for corps in ("".join(cle.decode().splitlines()[1:-1]),
                      base64.b64encode(cle).decode()):
            for debut in range(0, len(corps) - 12, 4):
                self.assertNotIn(corps[debut:debut + 12], dit)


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
                        self.verifier(fonction, texte.encode("utf-8", "surrogatepass"), cle)

    def test_cle_mal_etiquetee(self):
        """Format SEC1 sous l'en-tête PKCS8 : l'« OID » lu était un morceau de la clé."""
        cle = serialization.load_pem_private_key(self.privee, None)
        sec1 = cle.private_bytes(serialization.Encoding.DER,
                                 serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())
        for etiquette, lire, attendue in (
            ("PRIVATE KEY", pki.load_pqc_private_key_pem, pki.PrivateKeyLoadError),
            ("PUBLIC KEY", pki.load_pqc_public_key_pem, pki.PublicKeyLoadError),
        ):
            with self.subTest(etiquette=etiquette), self.assertRaises(attendue) as erreur:
                lire(pqc._b64_pem(etiquette, sec1))
            self.assertNotRegex(" ".join(str(e) for e in enchainees(erreur.exception)), r"\d\.\d")

    def test_mot_de_passe_invalide_non_cite(self):
        """`UnicodeEncodeError` garde le texte entier dans son attribut `object`."""
        secret = "Lomé-Kara-2026"
        mdp = secret + "\udcff"
        chiffree = pki.generateKeyPairBytes(algorithm="EC", private_key_password="mdp")[0]
        pqc_chiffree = pqc._encrypt_secret_pem("ML-DSA-65", b"s" * 32, "mdp")
        commun = dict(SUJET, ca_cert_pem=self.ca, ca_private_key_pem=chiffree,
                      ca_key_password=mdp)
        creer, lire = ValueError, pki.PrivateKeyLoadError
        with TemporaryDirectory() as d:
            for nom, attendue, fonction in (
                ("fichiers", creer, lambda: pki.generateKeyPair(
                    "alice", key_directory=d, algorithm="EC", private_key_password=mdp)),
                ("mémoire", creer, lambda: pki.generateKeyPairBytes(
                    algorithm="EC", private_key_password=mdp)),
                ("PQC", creer, lambda: pki.generateKeyPairPQC(private_key_password=mdp)),
                ("racine", lire, lambda: pki.createSelfSignedRootCertFromBytes(
                    private_key_pem=chiffree, key_password=mdp, **RACINE)),
                ("cert", lire, lambda: pki.createSignedCertFromBytes(self.publique, **commun)),
                ("inter", lire, lambda: pki.createSignedInterCertFromBytes(
                    self.publique, **commun)),
                ("lecture PQC", lire, lambda: pki.load_pqc_private_key_pem(pqc_chiffree, mdp)),
            ):
                with self.subTest(fonction=nom):
                    with self.assertRaisesRegex(attendue, "caractère invalide") as erreur:
                        fonction()
                    self.assertIs(type(erreur.exception), attendue)
                    self.assertNotIn(secret, tout_dire(erreur.exception))
            self.assertEqual(os.listdir(d), [])

    def test_valeurs_recues_non_citees(self):
        """Paramètres inversés : la clé arrive à la place d'un algorithme ou d'une ville."""
        texte = self.privee.decode()
        emis = dict(SUJET, ca_cert_pem=self.ca, ca_private_key_pem=self.privee)
        cle = serialization.load_pem_private_key(self.privee, None)
        demande = dict(country="TG", state="", city="Kara", org="ACME", common_name="a")

        def csr(**options):
            return pki.generateCsr(cle, **{**demande, **options})

        attendues = (ValueError, KeyError, pki.UnsupportedAlgorithmError)
        cas = {
            "algorithme": lambda v: pki.generateKeyPairBytes(algorithm=v),
            "courbe": lambda v: pki.generateKeyPairBytes(algorithm="EC", curve=v),
            "algorithme PQC": lambda v: pki.generateKeyPairPQC(algorithm=v),
            "profil": pki.certificate_profile_kwargs,
            "CSR, IP": lambda v: csr(ip_addresses=[v]),
            "CSR, nom DNS": lambda v: csr(alt_names=[v]),
            "racine, hash": lambda v: pki.createSelfSignedRootCertFromBytes(
                private_key_pem=self.privee, signature_hash=v, **RACINE),
        }
        for nom, fonction in (("cert", pki.createSignedCertFromBytes),
                              ("inter", pki.createSignedInterCertFromBytes),
                              ("hybride", pki.createSignedCertHybrid)):
            for champ in ("signature_hash", "ip_addresses", "alt_names", "ocsp_url", "city"):
                cas[f"{nom}, {champ}"] = lambda v, f=fonction, c=champ: f(
                    self.publique, **{**emis, c: [v] if c in ("ip_addresses", "alt_names") else v})
        for nom, fonction in cas.items():
            for forme, valeur in (("clé", texte), ("caractère invalide", texte[60:90] + "\udcff")):
                with self.subTest(parametre=nom, forme=forme):
                    try:
                        fonction(valeur)
                    except Exception as erreur:
                        self.assertIsInstance(erreur, attendues)
                        dit = tout_dire(erreur)
                    else:
                        continue  # valeur acceptée
                    self.assertNotIn(texte[62:78], dit)

    def test_les_motifs_restent_utiles(self):
        chiffree = pki.generateKeyPairBytes(algorithm="EC", private_key_password="mdp")[0]
        for cle, mot_de_passe, motif in (
            (chiffree, None, "mot de passe requis"),
            (chiffree, "faux", "mot de passe incorrect ou clé abîmée"),
            (self.privee, "mdp", "n'est pas chiffrée"),
            (self.publique, None, "pas du type attendu"),
            (b"n'importe quoi", None, "PEM mal formé"),
        ):
            with self.subTest(motif=motif), self.assertRaisesRegex(pki.PrivateKeyLoadError, motif):
                pki.createSelfSignedRootCertFromBytes(
                    private_key_pem=cle, key_password=mot_de_passe, **RACINE)

    def test_mauvais_mot_de_passe_qui_semble_bon(self):
        """`faux-131` déchiffre cette clé jetable en apparence : 1 mot de passe sur 256."""
        cle = b"""-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAPgLXTAMizHod1NCTc
iVzqAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQIZJxNC2q7zXDl80Y
lQfP1QRA0WkCqcQ9oxVfn8ukcaVZsXGqGZS8BFdRWhDhc+qQMCVhOL6BJg4zc86o
USiBLIfN97rckjkOzqKpBUdCCXgqHA==
-----END ENCRYPTED PRIVATE KEY-----
"""
        with self.assertRaisesRegex(ValueError, "deserialize"):  # et non « Incorrect password »
            serialization.load_pem_private_key(cle, b"faux-131")
        pki.createSelfSignedRootCertFromBytes(private_key_pem=cle, key_password="bon", **RACINE)
        emis = dict(SUJET, ca_cert_pem=self.ca, ca_private_key_pem=cle)
        for nom, appel in {
            "racine": lambda mdp: pki.createSelfSignedRootCertFromBytes(
                private_key_pem=cle, key_password=mdp, **RACINE),
            "cert": lambda mdp: pki.createSignedCertFromBytes(
                self.publique, **emis, ca_key_password=mdp),
            "hybride": lambda mdp: pki.createSignedCertHybrid(
                self.publique, **emis, ca_key_password=mdp),
            "lecture PQC": lambda mdp: pki.load_pqc_private_key_pem(cle, mdp),
        }.items():
            messages = []
            for mdp in ("faux-131", "faux-1"):
                with self.subTest(fonction=nom, mdp=mdp):
                    with self.assertRaisesRegex(
                            (ValueError, pki.PrivateKeyLoadError),
                            "mot de passe incorrect ou clé abîmée") as erreur:
                        appel(mdp)
                    messages.append((type(erreur.exception), str(erreur.exception)))
            self.assertEqual(len(set(messages)), 1)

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
    """Une clé donnée à la place d'un chemin, d'un dossier ou d'un nom."""

    def fonctions(self, d):
        ca, publique, privee = (os.path.join(d, n) for n in ("ca.pem", "pub.pem", "cle.pem"))
        for chemin, contenu in ((ca, self.ca), (publique, self.publique), (privee, self.privee)):
            with open(chemin, "wb") as f:
                f.write(contenu)
        fonctions = {
            "validité": pki.checkCertValidity,
            "informations": pki.getCertificateInfo,
            "propriétaire": pki.get_owner,
            "empreinte de clé": pki.getPublicKeyFingerprint,
            "empreinte de certificat": pki.getCertificateFingerprint,
            "demande": pki.parseCsr,
        }

        def ajouter(nom, fonction, corrects, a_essayer):
            for parametre in a_essayer:
                fonctions[f"{nom}, {parametre}"] = (
                    lambda p, parametre=parametre: fonction(**{**corrects, parametre: p}))

        sortie = ["output_folder", "output_filename"]
        ajouter("racine", pki.createSelfSignedRootCert,
                dict(RACINE, private_key_path=privee, output_folder=d),
                ["private_key_path", *sortie])
        for nom, fonction in (("cert", pki.createSignedCert), ("inter", pki.createSignedInterCert)):
            ajouter(nom, fonction,
                    dict(SUJET, public_key_path=publique, ca_cert_path=ca,
                         ca_private_key_path=privee, output_folder=d),
                    ["public_key_path", "ca_cert_path", "ca_private_key_path", "pseudo", *sortie])
        ajouter("CRL", pki.generateCRL,
                dict(ca_cert_path=ca, ca_private_key_path=privee, revoked_entries=[],
                     crl_number=1, output_folder=d),
                ["ca_cert_path", "ca_private_key_path", *sortie])
        ajouter("révocation", pki.revokeCert,
                dict(ca_cert_path=ca, ca_private_key_path=privee, serial_number=1,
                     crl_number=2, output_folder=d),
                ["ca_cert_path", "ca_private_key_path", "existing_crl_path", *sortie])
        ajouter("paire", pki.generateKeyPair,
                dict(uid="alice", algorithm="EC", key_directory=d, private_key_password="mdp"),
                ["uid", "key_directory"])
        return fonctions

    def test_cle_donnee_comme_chemin(self):
        rsa = pki.generateKeyPairBytes(key_size=2048)[0]
        ici = os.getcwd()
        self.addCleanup(os.chdir, ici)
        for algorithme, cle in (("EC", self.privee), ("RSA", rsa), ("PQC", self.privee_pqc)):
            with TemporaryDirectory() as d:
                os.chdir(d)  # une clé prise pour un dossier peut être créée
                try:
                    for nom, fonction in self.fonctions(d).items():
                        for forme, texte in pem_abimes(cle).items():
                            with self.subTest(cle=algorithme, fonction=nom, forme=forme):
                                self.verifier(fonction, texte, cle)
                                if "chemin" in nom or "_path" in nom:
                                    self.verifier(
                                        fonction, texte.encode("utf-8", "surrogatepass"), cle)
                finally:
                    os.chdir(ici)

    def test_fichier_existant_non_cite(self):
        """Le nom vient de l'appelant : il n'est pas repris non plus."""
        with TemporaryDirectory() as d:
            nom = "MHcCAQEEIInvente"
            options = dict(algorithm="EC", key_directory=d, private_key_password="mdp")
            pki.generateKeyPair(nom, **options)
            with self.assertRaisesRegex(pki.KeySaveError, "existe déjà") as erreur:
                pki.generateKeyPair(nom, **options)
            self.assertNotIn(nom, tout_dire(erreur.exception))

    def test_fichier_absent_types_inchanges(self):
        absent = os.path.join(tempfile.gettempdir(), "absent-de-test.pem")
        for fonction, erreur in (
            (pki.checkCertValidity, pki.CertificateFileNotFoundError),
            (pki.getCertificateInfo, pki.CertificateFileNotFoundError),
            (pki.get_owner, FileNotFoundError),
            (pki.parseCsr, FileNotFoundError),
        ):
            with self.subTest(fonction=fonction.__name__), \
                    self.assertRaisesRegex(erreur, "introuvable") as obtenue:
                fonction(absent)
            self.assertNotIn("absent-de-test", tout_dire(obtenue.exception))

    def test_autres_erreurs_du_systeme_types_inchanges(self):
        with TemporaryDirectory() as d:
            attendue = PermissionError if os.name == "nt" else IsADirectoryError
            with self.assertRaises(attendue) as obtenue:
                pki.parseCsr(d)  # un dossier
            self.assertIsNotNone(obtenue.exception.errno)
            self.assertNotIn(os.path.basename(d), tout_dire(obtenue.exception))


if __name__ == "__main__":
    unittest.main()
