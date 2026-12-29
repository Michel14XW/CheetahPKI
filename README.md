# CheetahPKI

**Version** : 0.1.0
**Auteur** : Michel KPEKPASSI | [GitHub](https://github.com/Michel14XW/cheetahpki)
**Licence** : MIT | Python ≥ 3.11

CheetahPKI est une bibliothèque Python de cryptographie PKI pour générer des paires de clés, créer et signer des certificats X.509, publier des CRL, vérifier la révocation via OCSP, extraire les métadonnées d'un certificat, calculer des empreintes et analyser des CSR.

Conçue pour être utilisée en backend Django (projet vXtend-PKI v3) mais utilisable dans tout projet Python.

> **Nouveau en 0.1.0** — **Post-quantique** : ML-DSA fonctionne sans rien installer de
> plus : clés, certificats, CSR et CRL. L'ancien repli en Python, qui n'était pas
> sûr, est retiré. **Corrections pour tous** : `getCertificateInfo` lit les certificats avec
> un nom DNS, et les CA créées par un autre logiciel signent correctement. Avant de mettre
> à jour :
> [Passer de la 0.0.25 à la 0.1.0](#passer-de-la-0025-à-la-010).

> **Nouveau en 0.0.25** — **Corrections de sécurité** : client OCSP, fichiers et mots de
> passe des clés, messages d'erreur. Certaines changent le comportement : lire
> « Ruptures » dans [CHANGELOG.md](CHANGELOG.md) avant de mettre à jour.

> **Nouveau en 0.0.24** — Certificat de **CA intermédiaire conforme RFC 5280** :
> BasicConstraints et KeyUsage **critiques**, **plus d'ExtendedKeyUsage** par défaut
> (il restreignait à serverAuth/clientAuth tous les certificats émis en dessous).
> Détails : voir [Changelog 0.0.24](#0024-2026-11-04).
>
> **Nouveau en 0.0.23** — Dépendances assainies : `djangorestframework` (inutilisé) retiré,
> plancher de sécurité `cryptography>=50.0.0`, extras `[pqc]` (liboqs-python) et `[test]`,
> fichiers `requirements.txt` / `requirements-dev.txt`. Aucun changement d'API.
> Détails : voir [Changelog 0.0.23](#0023-2026-11-03).
>
> **Nouveau en 0.0.22** — Profils de certificat réglables (interopérabilité **X-Road**) :
> - **`key_usage`**, **`extended_key_usage`** et **`subject`** sur `createSignedCertFromBytes`,
>   `createSignedCert` et `createSignedCertHybrid` (optionnels, rétrocompatibles).
> - **`extra_extensions` remplace** désormais l'extension par défaut de même OID au lieu de lever
>   « This extension has already been set » ; `NO_EXTENDED_KEY_USAGE` = pas d'EKU.
> - **4 nouveaux profils** : `xroad_sign`, `xroad_auth`, `ocsp_signing`, `timestamping`
>   + helper `certificate_profile_kwargs(profile)`.
> - Reprise du **DN d'un CSR tel quel** (`subject=csr.subject` : `serialNumber`, `C` non standard…).
>
> Détails : voir [Changelog 0.0.22](#0022-2026-11-03).
>
> **Nouveau en 0.0.21** — `revokeCert()` : wrapper de révocation (charge la CRL courante,
> ajoute l'entrée, re-signe).
>
> **Nouveau en 0.0.20** — Normalisation du sujet (DN) et du SubjectAltName,
> alignée RFC 5280 :
> - **E-mail optionnel** — un `email=""` est accepté (validé seulement s'il est fourni).
> - **E-mail hors DN** — `emailAddress` n'est plus dans le sujet (déprécié RFC 5280 §4.1.2.6) ; s'il est fourni, il va dans le SAN `rfc822Name`.
> - **Plus de RDN vides** — `ST`/`L`/`OU` vides ne sont plus émis ; le pays `C` n'est inclus que s'il fait 2 lettres (normalisé en majuscules) au lieu de planter.
> - **SAN conditionnel** — l'extension n'est posée que si elle contient au moins un nom.
>
> Aucune signature publique ne change. Détails : voir [Changelog 0.0.20](#0020-2026-06-01).
>
> **Nouveau en 0.0.17** — `generateCsr()` accepte désormais des clés Ed25519 et Ed448.
> Un helper interne `_hash_for_key()` détermine l'algorithme de hash de signature selon le type de clé : `None` pour Ed25519 / Ed448 (hash intégré au schéma de signature, exigé par `cryptography`), `SHA-256` pour RSA / ECDSA (comportement historique préservé). Corrige le `ValueError: "Algorithm must be None when signing via ed25519 or ed448"` rencontré lors de la génération d'une CSR avec une clé Edwards. Rétrocompatibilité totale — aucun changement de signature.
>
> Détails : voir [Changelog 0.0.17](#0017-2026-05-20).
>
> **Nouveau en 0.0.16** — Refonte v3 :
> - **Client OCSP léger** `checkOCSPStatus()` (RFC 6960) pour vérifier en ligne le statut d'un certificat sans dépendance HTTP tierce.
> - **`KeyPairResult` + `generateKeyPairBytesEx()`** — dataclass enrichi exposant `is_password_protected` et `fingerprint_sha256` calculés en une passe (zéro double-chargement).
> - **`extra_extensions`** sur `createSignedCertFromBytes` / `createSignedInterCertFromBytes` — injection d'extensions X.509 personnalisées via un `CertificateTemplate` côté Django.
> - **`DEFAULT_EXTENSIONS_BY_PROFILE`** — profils EKU prêts à l'emploi : `tls_server`, `tls_client`, `email_smime`, `code_signing`.
> - **Nettoyage `default_backend()`** — suppression complète des `backend=default_backend()` (déprécié depuis `cryptography` 3.x). Le module charge désormais sans aucun `CryptographyDeprecationWarning`.
>
> Détails : voir [Changelog 0.0.16](#0016-2026-05-15).
>
> **Nouveau en 0.0.14** — API *bytes-first* pour les workflows Vault / HSM : toutes les primitives de signature disposent d'une variante `*FromBytes` qui accepte du PEM en mémoire (plutôt qu'un chemin de fichier). Voir la section [API bytes (0.0.14)](#api-bytes-0014).

---

## Sommaire

- [Algorithmes supportés](#algorithmes-supportés)
- [Installation](#installation)
- [Arborescence](#arborescence)
- [Utilisation](#utilisation)
  - [1. Génération d'une paire de clés](#1-génération-dune-paire-de-clés--generatekeypair)
  - [2. Certificat auto-signé (CA racine)](#2-certificat-auto-signé-ca-racine--createselfsigedrootcert)
  - [3. Certificat CA intermédiaire](#3-certificat-ca-intermédiaire--createsignedintercert)
  - [4. Certificat utilisateur](#4-certificat-utilisateur--createsignedcert)
  - [5. Vérification de validité](#5-vérification-de-validité--checkcertvalidity)
  - [6. Informations sur un certificat](#6-informations-sur-un-certificat)
  - [7. Publication de CRL](#7-publication-de-crl--generatecrl-0013)
  - [8. Empreintes (fingerprints)](#8-empreintes-fingerprints)
  - [9. Génération et analyse de CSR](#9-génération-et-analyse-de-csr)
- [API bytes (0.0.14)](#api-bytes-0014)
- [Post-quantique](#post-quantique)
  - [Passer de la 0.0.25 à la 0.1.0](#passer-de-la-0025-à-la-010)
- [Nouveautés 0.0.16](#nouveautés-0016)
  - [KeyPairResult — paire de clés enrichie](#keypairresult--paire-de-clés-enrichie)
  - [Client OCSP — checkOCSPStatus](#client-ocsp--checkocspstatus)
  - [Profils d'extensions — DEFAULT_EXTENSIONS_BY_PROFILE](#profils-dextensions--default_extensions_by_profile)
- [Exceptions](#exceptions)
- [Changelog](#changelog)
- [Licence](#licence)

---

## Algorithmes supportés

| Algorithme | Clé | Statut |
|-----------|-----|--------|
| RSA | 2048 / 4096 bits | ✅ Stable |
| ECDSA P-256 | 256 bits | ✅ Stable |
| ECDSA P-384 | 384 bits | ✅ Stable |
| ECDSA P-521 | 521 bits | ✅ Stable |
| Ed25519 | 256 bits | ✅ Stable |
| Ed448 | 448 bits | ✅ Stable |

### Algorithmes post-quantiques

| Algorithme | Niveau NIST | Norme | Calcul fait par | Statut |
|-----------|-------------|-------|-----------------|--------|
| ML-DSA-44 / 65 / 87 (ex-Dilithium2 / 3 / 5) | 2 / 3 / 5 | FIPS 204 | `cryptography` | ✅ Norme définitive, échanges vérifiés avec OpenSSL et liboqs |
| SLH-DSA-SHA2-128f / 128s / 192f / 256f | 1 / 1 / 3 / 5 | FIPS 205 | liboqs | 🧪 Essais : liboqs déconseille la production |
| SLH-DSA-SHAKE-128f / 256f | 1 / 5 | FIPS 205 | liboqs | 🧪 Essais : liboqs déconseille la production |
| Falcon-512 / 1024 | 1 / 5 | FIPS 206 (pas définitive) | liboqs | 🧪 Expérimental : norme et OID provisoires |

CheetahPKI lui-même n'a pas été audité par un tiers. Détails :
[Post-quantique](#post-quantique).

Constantes exportées :

```python
from cheetahpki import SUPPORTED_ALGORITHMS, SUPPORTED_CURVES, SUPPORTED_REVOCATION_REASONS

# SUPPORTED_ALGORITHMS         = ("RSA", "EC", "Ed25519", "Ed448")
# SUPPORTED_CURVES             = ("P-256", "P-384", "P-521")
# SUPPORTED_REVOCATION_REASONS = ("unspecified", "key_compromise", "ca_compromise",
#                                  "affiliation_changed", "superseded",
#                                  "cessation_of_operation", "certificate_hold",
#                                  "privilege_withdrawn", "aa_compromise",
#                                  "remove_from_crl")

from cheetahpki import SUPPORTED_PQC_ALGORITHMS, PQC_ALGORITHMS, PQC_BACKEND
# SUPPORTED_PQC_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
#                             "Falcon-512", "Falcon-1024",
#                             "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s",
#                             "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256f",
#                             "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-256f")
# PQC_BACKEND = "cryptography" (ML-DSA) | "liboqs" (tous les algorithmes)
```

---

## Installation

```bash
# Depuis GitHub (branche main)
pip install git+https://github.com/Michel14XW/cheetahpki.git

# Avec Falcon et SLH-DSA (inutile pour ML-DSA), toujours depuis ce dépôt. Installer
# AVANT la bibliothèque C liboqs 0.17.0 (cf. OQS_INSTALL_PATH)
pip install "cheetahpki[pqc] @ git+https://github.com/Michel14XW/cheetahpki.git"

# En mode éditable (dev local) + outils de test
pip install -e ".[test]"        # ou : pip install -r requirements-dev.txt
python -m pytest tests/
```

> **En production, figer la version.** `main` peut contenir des ruptures (voir
> `CHANGELOG.md`). Ajouter à l'adresse `@` et une étiquette publiée dans ce dépôt, ou
> l'empreinte complète d'un commit : `...cheetahpki.git@<étiquette ou commit>`.

**Dépendances** (0.1.0) :

| Type | Paquet | Rôle |
|------|--------|------|
| obligatoire | `cryptography>=50.0.0,<52` | Tout le moteur X.509 / clés / CRL / OCSP, et ML-DSA. Plancher de sécurité : les versions antérieures ont des vulnérabilités connues (pip-audit). Plafond : seules les versions majeures testées (50 et 51) sont acceptées. |
| optionnel `[pqc]` | `liboqs-python>=0.17.0` | Falcon, SLH-DSA et anciennes clés ML-DSA créées par liboqs. Demande la bibliothèque C liboqs 0.17.0 ou plus, installée à part. |
| optionnel `[test]` | `pytest>=9.0.3` | Suite `tests/`. |

Le client OCSP (`checkOCSPStatus`) n'utilise que la bibliothèque standard (`urllib`).

## Arborescence

```
cheetahpki/
├── __init__.py                 ← exports publics + constantes SUPPORTED_*
├── generateKeyPair.py          ← RSA, ECDSA P-256/384/521, Ed25519, Ed448
│                                  + KeyPairResult dataclass (0.0.16)
│                                  + generateKeyPairBytesEx() (0.0.16)
├── createSelfSignedRootCert.py ← certificat CA racine auto-signé
├── createSignedCert.py         ← cert utilisateur signé par CA (+ AIA/CRL 0.0.13, extra_extensions 0.0.16)
├── createSignedInterCert.py    ← cert CA intermédiaire signé par CA racine (+ AIA/CRL 0.0.13, extra_extensions 0.0.16)
├── generateCsr.py              ← génération de CSR à partir d'une clé privée
├── parseCsr.py                 ← analyse d'un fichier CSR existant
├── generateCRL.py              ← CRL RFC 5280 (nouveau 0.0.13)
├── checkCertValidity.py        ← jours restants avant expiration
├── checkOCSP.py                ← client OCSP RFC 6960 (nouveau 0.0.16)
├── getCertInfo.py              ← helpers unitaires (CN, serial, dates)
├── getCertificateInfo.py       ← extraction consolidée (nouveau 0.0.13)
├── extensions.py               ← DEFAULT_EXTENSIONS_BY_PROFILE (nouveau 0.0.16)
├── pqc.py                       ← signatures post-quantiques ML-DSA/SLH-DSA/Falcon (nouveau 0.0.18)
├── fingerprint.py              ← empreintes SHA-256 de certificat et de clé publique
└── exceptions.py               ← hiérarchie d'exceptions typées (+ OCSPCheckError 0.0.16)
```

---

## Utilisation

### 1. Génération d'une paire de clés — `generateKeyPair`

```python
from cheetahpki import generateKeyPair

# RSA 4096 (défaut — rétrocompatible avec toutes les versions précédentes)
priv, pub = generateKeyPair(uid="alice")

# RSA 2048 avec mot de passe sur la clé privée
priv, pub = generateKeyPair(uid="alice", key_size=2048,
                             private_key_password="monMotDePasse")

# ECDSA P-256
priv, pub = generateKeyPair(uid="bob", algorithm="EC", curve="P-256")

# ECDSA P-384 avec mot de passe
priv, pub = generateKeyPair(uid="carol", algorithm="EC", curve="P-384",
                             private_key_password="s3cr3t")

# ECDSA P-521
priv, pub = generateKeyPair(uid="dave", algorithm="EC", curve="P-521")

# Ed25519
priv, pub = generateKeyPair(uid="eve", algorithm="Ed25519")

# Ed448
priv, pub = generateKeyPair(uid="frank", algorithm="Ed448")
```

**Paramètres :**

| Paramètre | Type | Défaut | Description |
|-----------|------|--------|-------------|
| `uid` | str | — | Identifiant unique du propriétaire (utilisé dans le nom de fichier). Lettres, chiffres, espace et `. _ - @ +` ; un chemin est refusé (`ValueError`). |
| `key_size` | int | 4096 | Taille RSA en bits (ignoré pour EC/Ed*). |
| `key_directory` | str | `"tmp/keys"` | Répertoire de sortie. |
| `private_key_password` | str | None | Chiffre la clé privée. `None` : clé en clair. Une chaîne vide est refusée. |
| `algorithm` | str | `"RSA"` | `"RSA"`, `"EC"`, `"Ed25519"`, `"Ed448"`. |
| `curve` | str | `"P-256"` | Courbe EC uniquement : `"P-256"`, `"P-384"`, `"P-521"`. |
| `overwrite` | bool | `False` | Remplacer une paire existante du même `uid`. L'ancienne clé privée est alors perdue. |

**Retourne :** `(private_key_path: str, public_key_path: str)`

**Clé existante :** si l'un des deux fichiers existe déjà, `KeySaveError` et rien
n'est écrit, sauf avec `overwrite=True`. Sous Windows, « Alice » et « alice »
désignent le même fichier.

**Après un arrêt brutal** (`kill`, coupure de courant), l'ancienne clé privée n'est
jamais perdue, mais la clé publique peut être seule, ou ne plus correspondre à la clé
privée. L'appel suivant refuse d'écrire et le dit ; avec un autre mot de passe, il ne
peut pas comparer les deux clés.

- **Clé publique seule** : la nouvelle clé privée n'existe que dans un fichier `.tmp`.
  Vérifier que la clé privée n'est pas rangée ailleurs, puis relancer la génération avec
  `overwrite=True`.
- **Clé privée présente** : ne pas utiliser `overwrite=True` si elle sert, mais
  recalculer la clé publique.

```bash
openssl pkey -in alice_private_key.pem -pubout -out alice_public_key.pem
```

Supprimer ensuite les fichiers `cheetahpki-*.tmp` du dossier : ils peuvent contenir une
clé privée, aussi protégée que l'originale.

**Appels simultanés :** le dossier est verrouillé pendant l'écriture. Certains partages
réseau ne connaissent pas ce verrou. Garder le dossier en mode 700 : un autre compte
qui peut le lire peut bloquer l'écriture (erreur au bout de 10 secondes, rien n'est
perdu).

**Droits des fichiers :** la clé privée n'est lisible que par le compte qui l'a
créée, dès la création du fichier : mode 600, ou liste d'accès fermée sous Windows
(propriétaire, système, administrateurs). Le dossier est en mode 700 s'il est créé
par la fonction. Un disque sans droits d'accès (FAT, certains partages réseau)
n'offre pas cette protection. Sans mot de passe, un `UserWarning` est émis.

**Format des clés générées :**
- RSA sans mot de passe → PEM `TraditionalOpenSSL` (`BEGIN RSA PRIVATE KEY`).
- EC / Ed25519 / Ed448 sans mot de passe → PEM `PKCS8` (RFC 5958).
- Avec mot de passe, tous les algorithmes → PEM `PKCS8` chiffré (`BEGIN ENCRYPTED
  PRIVATE KEY`) : AES-256-CBC, clé tirée du mot de passe par 600 000 tours de
  PBKDF2-HMAC-SHA256. Lire une telle clé prend une fraction de seconde.

> **Clés avec mot de passe créées jusqu'en 0.0.24** — Elles restent lisibles, mais
> protègent mal le mot de passe : ancien format pour RSA, 2 048 tours seulement pour
> EC, Ed25519 et Ed448. Les rechiffrer :
>
> ```bash
> openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000 -in ancienne.pem -out nouvelle.pem
> ```
>
> L'ancien fichier reste exploitable tant qu'il existe : le supprimer, ainsi que ses
> copies.

> **Tip Vault** — Pour stocker la clé privée dans HashiCorp Vault, générez dans un répertoire temporaire, lisez le PEM, envoyez-le dans Vault, puis supprimez le fichier :
>
> ```python
> import tempfile
> from pathlib import Path
>
> with tempfile.TemporaryDirectory() as tmp:
>     priv_path, pub_path = generateKeyPair(uid="alice", key_directory=tmp)
>     private_pem = Path(priv_path).read_bytes()
>     # vault.store_private_key(uid="alice", pem_bytes=private_pem)
>     # Le TemporaryDirectory supprime le fichier automatiquement à la sortie
> ```

---

### 2. Certificat auto-signé (CA racine) — `createSelfSignedRootCert`

```python
from cheetahpki import createSelfSignedRootCert

cert_path = createSelfSignedRootCert(
    pseudo="RootCA",
    company="MonEntreprise",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="ca@monentreprise.tg",
    valid_days=3650,
    private_key_path="tmp/keys/root_private_key.pem",
    key_password=None,           # optionnel
    output_folder="tmp/certs",
    output_filename="root_ca",
)
# Retourne : chemin vers le certificat PEM généré
```

---

### 3. Certificat CA intermédiaire — `createSignedInterCert`

```python
from cheetahpki import createSignedInterCert

cert_path = createSignedInterCert(
    public_key_path="tmp/keys/inter_public_key.pem",
    pseudo="CA_Inter",
    company="MonEntreprise",
    department="DSI",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="inter@monentreprise.tg",
    valid_days=365,
    ca_private_key_path="tmp/keys/root_private_key.pem",
    ca_cert_path="tmp/certs/root_ca.pem",
    ca_key_password=None,
    alt_names=["ca-inter.monentreprise.tg"],
    ip_addresses=["192.168.1.10"],
    output_folder="tmp/certs",
    output_filename="inter_ca",
    # Extensions AIA + CRLDP (optionnelles, rétrocompatibles — nouveau 0.0.13)
    ocsp_url="http://pki.monentreprise.tg/ocsp/",
    ca_issuers_url="http://pki.monentreprise.tg/ca.pem",
    crl_url="http://pki.monentreprise.tg/crl/1/latest/",
)
```

---

### 4. Certificat utilisateur — `createSignedCert`

```python
from cheetahpki import createSignedCert

cert_path = createSignedCert(
    public_key_path="tmp/keys/user_public_key.pem",
    pseudo="alice",
    company="MonEntreprise",
    department="RH",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="alice@monentreprise.tg",
    valid_days=60,
    ca_private_key_path="tmp/keys/inter_private_key.pem",
    ca_cert_path="tmp/certs/inter_ca.pem",
    ca_key_password=None,
    alt_names=["alice.monentreprise.tg"],
    ip_addresses=["192.168.1.50"],
    output_folder="tmp/certs",
    output_filename="alice_cert",
    # Extensions AIA + CRLDP (optionnelles — obligatoires en prod pour
    # que les clients puissent vérifier la validité en ligne)
    ocsp_url="http://pki.monentreprise.tg/ocsp/",
    ca_issuers_url="http://pki.monentreprise.tg/ca.pem",
    crl_url="http://pki.monentreprise.tg/crl/1/latest/",
)
```

> **Note** — Si `ocsp_url`, `ca_issuers_url` ou `crl_url` est omis, l'extension
> correspondante n'est pas injectée. Rétrocompatibilité totale avec les appels existants.

> **Fichier de sortie** (certificats racine, intermédiaire et final) — Un certificat
> existant n'est jamais remplacé, sauf avec `overwrite=True` ; sinon
> `CertificateSaveError`, avant toute signature. Sans `output_filename`, le fichier
> s'appelle `<pseudo>_certificate.pem` : `pseudo` ne peut alors contenir ni `/`, ni
> `\`, ni `:`, ni leurs principales imitations Unicode, ni caractère invisible ou qui
> inverse le sens de lecture (`ValueError`), ni, sous Windows, `* ? < > |` et guillemets. Deux lettres d'alphabets
> différents peuvent encore se ressembler : ne pas se fier au seul nom. Certificat
> générique (`*.exemple.tg`) sous Windows : donner `output_filename`. `output_filename`
> accepte un chemin : ne pas y mettre une saisie d'utilisateur sans la contrôler.

---

### 5. Vérification de validité — `checkCertValidity`

```python
from cheetahpki import checkCertValidity

days = checkCertValidity(cert_file="tmp/certs/alice_cert.pem")
# Retourne le nombre de jours restants (int), ou None si le certificat est expiré
```

---

### 6. Informations sur un certificat

#### Helpers unitaires — `getCertInfo`

```python
from cheetahpki import get_owner, get_serial_number, get_validity_start, get_validity_end

owner  = get_owner(cert_pem_path="tmp/certs/alice_cert.pem")
serial = get_serial_number(cert_pem_path="tmp/certs/alice_cert.pem")
start  = get_validity_start(cert_pem_path="tmp/certs/alice_cert.pem")
end    = get_validity_end(cert_pem_path="tmp/certs/alice_cert.pem")
```

#### Extraction consolidée — `getCertificateInfo` (0.0.13)

Récupère toutes les métadonnées en un seul appel. Conçu pour alimenter directement les champs d'un modèle Django `Certificate` après émission.

```python
from cheetahpki import getCertificateInfo

info = getCertificateInfo(cert_pem_path="tmp/certs/alice_cert.pem")

info["common_name"]                   # "alice"
info["subject_dn"]                    # "CN=alice,OU=RH,O=Acme,L=Lomé,..."
info["issuer_dn"]                     # DN complet de la CA intermédiaire
info["serial_number_int"]             # int — utilisé pour les entrées CRL
info["serial_number_hex"]             # "3F2A...", utile pour l'affichage
info["validity_start"]                # datetime UTC
info["validity_end"]                  # datetime UTC
info["days_remaining"]                # int
info["is_expired"]                    # bool
info["key_algorithm"]                 # "RSA" | "EC" | "Ed25519" | "Ed448" | "ML-DSA-65"…
                                      # algorithme inconnu : son nom, à défaut son OID
info["key_size_or_curve"]             # "2048" | "secp256r1" | "256" | ...
info["signature_algorithm"]           # "sha256WithRSAEncryption" | ...
info["fingerprint_sha256"]            # "AA:BB:..."
info["public_key_fingerprint_sha256"] # "AA:BB:..."
info["san"]                           # {dns: [...], ip: [...], email: [...]}
info["aia"]                           # {ocsp_urls: [...], ca_issuers_urls: [...]}
info["crl_distribution_points"]       # ["http://.../crl/1/latest/", ...]
info["basic_constraints"]             # {ca: bool, path_length: int|None}
info["is_ca"]                         # bool
info["key_usage"]                     # {digital_signature: True, ...}
```

---

### 7. Publication de CRL — `generateCRL` (0.0.13)

Produit une Certificate Revocation List signée par la CA fournie, au format PEM et DER.

Pour une diffusion HTTP conforme RFC 5280, servir le DER avec `Content-Type: application/pkix-crl`.

```python
import datetime
from cheetahpki import generateCRL, CRLRevocationEntry, SUPPORTED_REVOCATION_REASONS

entries = [
    CRLRevocationEntry(
        serial_number=0x3F2A1E,  # int décimal (utiliser info["serial_number_int"] après getCertificateInfo)
        revocation_date=datetime.datetime.now(datetime.timezone.utc),
        reason="key_compromise",  # cf. SUPPORTED_REVOCATION_REASONS
    ),
    CRLRevocationEntry(
        serial_number=0xABCD,
        revocation_date=datetime.datetime(2026, 3, 15, 0, 0, tzinfo=datetime.timezone.utc),
        reason="cessation_of_operation",
    ),
]

crl_pem_path, crl_der_bytes = generateCRL(
    ca_cert_path="tmp/certs/inter_ca.pem",
    ca_private_key_path="tmp/keys/inter_private_key.pem",
    revoked_entries=entries,        # liste de CRLRevocationEntry
    crl_number=7,                   # strictement croissant à chaque nouvelle CRL
    next_update_days=7,             # durée de validité de la CRL en jours
    ca_key_password=None,           # optionnel
    output_folder="tmp/crl",
    output_filename="inter_ca_crl",
)

# crl_pem_path  : str   — chemin vers le fichier CRL PEM généré
# crl_der_bytes : bytes — contenu DER, prêt pour la diffusion HTTP
```

**Raisons de révocation supportées** (RFC 5280 §5.3.1) :

```python
SUPPORTED_REVOCATION_REASONS = (
    "unspecified",            # 0
    "key_compromise",         # 1 — clé privée compromise
    "ca_compromise",          # 2 — clé CA compromise
    "affiliation_changed",    # 3 — changement d'organisation
    "superseded",             # 4 — remplacé par un nouveau certificat
    "cessation_of_operation", # 5 — service arrêté
    "certificate_hold",       # 6 — suspension temporaire
    "privilege_withdrawn",    # 9 — privilèges retirés
    "aa_compromise",          # 10 — AA compromise
    "remove_from_crl",        # 8 — retrait de la CRL (suspension levée)
)
```

**Notes importantes :**
- `crl_number` doit être **strictement croissant** pour chaque CA — ne jamais réutiliser un numéro déjà émis.
- La CRL liste **tous les certificats révoqués actifs**, pas seulement les nouveaux. Reconstruire la liste complète à chaque publication.
- Les certificats expirés **peuvent** être retirés de la CRL après leur expiration (optimisation de taille).

---

### 8. Empreintes (fingerprints)

```python
from cheetahpki import getCertificateFingerprint, getPublicKeyFingerprint

fp_cert = getCertificateFingerprint(cert_pem_path="tmp/certs/alice_cert.pem")
# Retourne : "AA:BB:CC:..." (SHA-256 du certificat DER)

fp_key = getPublicKeyFingerprint(pub_key_pem_path="tmp/keys/user_public_key.pem")
# Retourne : "AA:BB:CC:..." (SHA-256 de la clé publique DER)
```

---

### 9. Génération et analyse de CSR

```python
from cheetahpki import generateCsr, parseCsr
from cryptography.hazmat.primitives.serialization import load_pem_private_key

# Générer une CSR à partir d'une clé privée existante
with open("tmp/keys/user_private_key.pem", "rb") as f:
    private_key = load_pem_private_key(f.read(), password=None)

csr_pem = generateCsr(
    private_key=private_key,
    country="TG",
    state="Maritime",
    city="Lomé",
    org="MonEntreprise",
    common_name="alice.monentreprise.tg",
    alt_names=["alice.monentreprise.tg"],   # optionnel
    ip_addresses=["192.168.1.50"],           # optionnel
)
# csr_pem : bytes PEM

with open("tmp/alice.csr", "wb") as f:
    f.write(csr_pem)

# Analyser un fichier CSR existant
info = parseCsr("tmp/alice.csr")
# Retourne un dict : {pseudo, company, city, region, country_code, email, alt_names, ip_addresses}
# `pseudo` est le nom commun. Un champ absent de la demande vaut None.
```

---

## API bytes (0.0.14)

Les variantes `*FromBytes` opèrent intégralement en mémoire : elles prennent
du PEM sous forme de `bytes` et retournent du PEM sous forme de `bytes`.
Rien n'est écrit sur disque — idéal pour les intégrations Vault / HSM /
services managés qui fournissent les clés via API.

```python
from cheetahpki import (
    createSelfSignedRootCertFromBytes,
    createSignedCertFromBytes,
    createSignedInterCertFromBytes,
    get_owner_from_bytes,
    get_serial_number_from_bytes,
    get_validity_start_from_bytes,
    get_validity_end_from_bytes,
)

# 1. Certificat auto-signé (CA racine) à partir d'une clé privée en mémoire
root_cert_pem: bytes = createSelfSignedRootCertFromBytes(
    pseudo="RootCA",
    company="Acme",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="ca@acme.tg",
    valid_days=3650,
    private_key_pem=root_priv_pem,   # bytes — lus depuis Vault/KMS
    key_password=None,
)

# 2. Certificat intermédiaire signé par la racine, tout en mémoire
inter_cert_pem: bytes = createSignedInterCertFromBytes(
    public_key_pem=inter_pub_pem,
    pseudo="CA_Inter",
    company="Acme",
    department="DSI",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="inter@acme.tg",
    valid_days=1825,
    ca_private_key_pem=root_priv_pem,
    ca_cert_pem=root_cert_pem,
    ocsp_url="http://pki.acme.tg/ocsp/",
    ca_issuers_url="http://pki.acme.tg/ca.pem",
    crl_url="http://pki.acme.tg/crl/1/latest/",
)

# 3. Certificat utilisateur signé par l'intermédiaire
user_cert_pem: bytes = createSignedCertFromBytes(
    public_key_pem=user_pub_pem,
    pseudo="alice",
    company="Acme",
    department="RH",
    city="Lomé",
    region="Maritime",
    country_code="TG",
    email="alice@acme.tg",
    valid_days=365,
    ca_private_key_pem=inter_priv_pem,
    ca_cert_pem=inter_cert_pem,
    ocsp_url="http://pki.acme.tg/ocsp/",
    ca_issuers_url="http://pki.acme.tg/ca.pem",
    crl_url="http://pki.acme.tg/crl/1/latest/",
)

# 4. Métadonnées sans toucher au disque
owner  = get_owner_from_bytes(user_cert_pem)
serial = get_serial_number_from_bytes(user_cert_pem)
start  = get_validity_start_from_bytes(user_cert_pem)
end    = get_validity_end_from_bytes(user_cert_pem)
```

**Convention** : toutes les fonctions `*FromBytes` attendent et retournent
du PEM. Si vos sources sont en DER, convertissez d'abord via
`cryptography.x509.load_der_x509_certificate(...).public_bytes(
serialization.Encoding.PEM)`.

Les variantes chemin historiques (`createSelfSignedRootCert`,
`createSignedCert`, `createSignedInterCert`, `get_owner`, …) sont
conservées et délèguent désormais aux variantes bytes — rétrocompatibilité
totale.

---

## Post-quantique

Trois familles de signatures prévues pour résister à un ordinateur quantique. Le module
`pqc` encode les clés et les certificats ; aucun algorithme cryptographique n'y est
programmé.

| Famille | Calcul fait par | À installer en plus | Norme |
|---|---|---|---|
| **ML-DSA** (ex-Dilithium) | `cryptography` | rien | FIPS 204, définitive |
| **SLH-DSA** (ex-SPHINCS+) | liboqs | liboqs et `liboqs-python` | FIPS 205, définitive |
| **Falcon** (FN-DSA) | liboqs | liboqs et `liboqs-python` | FIPS 206, pas encore définitive |

**Par défaut, choisir ML-DSA-65.** Le projet liboqs écrit lui-même qu'il
[ne recommande pas sa bibliothèque en production](https://github.com/open-quantum-safe/liboqs#limitations-and-security) :
garder Falcon et SLH-DSA pour des essais.

Pour ces deux familles, installer la bibliothèque C soi-même (voir
[Installation](#installation)) : `liboqs-python` sait la télécharger et la compiler, mais
CheetahPKI ne le laisse pas faire. Elle est cherchée au premier usage de Falcon ou de
SLH-DSA, ou en lisant `PQC_BACKEND`, dans le système et dans `OQS_INSTALL_PATH` (à défaut
`~/_oqs`).

```python
from cheetahpki import PQC_AVAILABLE, PQC_BACKEND, PQCSigner, list_pqc_algorithms

print(PQC_AVAILABLE)                       # True : au moins un algorithme utilisable
print(PQC_BACKEND)                         # "cryptography" (ML-DSA seul) ou "liboqs" (tous)
print(list_pqc_algorithms()["signature"])  # les algorithmes utilisables ici
print(PQCSigner("ML-DSA-65").backend)      # "cryptography", même si liboqs est là
```

`PQC_AVAILABLE` vaut `False` et `PQC_BACKEND` vaut `"none"` seulement si `cryptography`
vient d'une distribution liée à un OpenSSL antérieur à la 3.5, sans liboqs. Installer
alors le paquet de PyPI. Un algorithme indisponible lève `UnsupportedAlgorithmError`.

### Génération de clés — `generateKeyPairPQC`

```python
from cheetahpki import generateKeyPairPQC, load_pqc_private_key_pem

cle = generateKeyPairPQC("ML-DSA-65")            # ou l'ancien nom "Dilithium3"
print(cle.key_algorithm, cle.backend, cle.fingerprint_sha256)

protegee = generateKeyPairPQC("ML-DSA-65", private_key_password="motdepasse")
algorithme, graine = load_pqc_private_key_pem(protegee.private_key_pem, "motdepasse")
```

Le `PQCKeyPairResult` a les champs de `KeyPairResult`, plus `backend` et
`is_experimental` (`True` pour Falcon seulement).

| | Format | Lu par OpenSSL 3.5 et plus |
|---|---|---|
| Clé publique | SubjectPublicKeyInfo | oui, sauf Falcon |
| Clé privée ML-DSA, sans mot de passe | PKCS#8, graine de 32 octets (RFC 9881) | oui |
| Clé privée SLH-DSA, sans mot de passe | PKCS#8 (RFC 9909) | oui |
| Clé privée Falcon, sans mot de passe | PKCS#8, sans norme | non |
| Clé privée avec mot de passe | `PQC ENCRYPTED PRIVATE KEY`, propre à CheetahPKI (PBKDF2-SHA256, 600 000 tours, AES-256-GCM) | non |

Dans le format avec mot de passe, la clé et le nom de son algorithme sont protégés : les
modifier rend la clé illisible. Pour donner une clé ML-DSA protégée à un autre logiciel,
l'écrire au format standard :

```python
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

standard = mldsa.MLDSA65PrivateKey.from_seed_bytes(graine).private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.BestAvailableEncryption(b"motdepasse"))
```

CheetahPKI relit ce format, et les clés ML-DSA écrites en clair par `openssl genpkey`.
Une clé ML-DSA **chiffrée** par OpenSSL est refusée, même avec le bon mot de passe
(« mot de passe incorrect ou clé abîmée ») : OpenSSL y met aussi la forme développée, que
`cryptography` ne lit pas. La convertir d'abord :

```bash
openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000 \
  -provparam ml-dsa.output_formats=seed-only -in ancienne.pem -out nouvelle.pem
```

### CA en ML-DSA avec les fonctions ordinaires

`createSelfSignedRootCert`, `createSignedInterCert`, `createSignedCert`, leurs variantes en
mémoire, `generateCRL` et `revokeCert` acceptent une clé ML-DSA, avec ou sans mot de passe.
`signature_hash` est alors sans effet.

```python
from cheetahpki import createSelfSignedRootCertFromBytes, createSignedCertFromBytes

racine = createSelfSignedRootCertFromBytes(
    pseudo="ACME Root", company="ACME", city="Lomé", region="Maritime", country_code="TG",
    email="", valid_days=3650,
    private_key_pem=protegee.private_key_pem, key_password="motdepasse")

final = createSignedCertFromBytes(
    public_key_pem=cle.public_key_pem, pseudo="alice", company="ACME", department="IT",
    city="Lomé", region="Maritime", country_code="TG", email="alice@acme.tg", valid_days=365,
    ca_private_key_pem=protegee.private_key_pem, ca_cert_pem=racine,
    ca_key_password="motdepasse")
```

`generateCsr` prend un objet clé, pas un PEM :

```python
from cheetahpki import generateCsr

demande = generateCsr(
    mldsa.MLDSA65PrivateKey.from_seed_bytes(graine), country="TG", state="Maritime",
    city="Lomé", org="ACME", common_name="www.acme.tg", alt_names=["www.acme.tg"])
```

`checkOCSPStatus` refuse encore une réponse OCSP signée en ML-DSA.

### Clé du sujet et clé de la CA de familles différentes — `createSignedCertHybrid`

Pour tous les algorithmes, dont Falcon et SLH-DSA. La clé de la CA peut être classique
(RSA, EC, Ed25519, Ed448) ou post-quantique.

```python
from cheetahpki import createSignedCertHybrid, generateKeyPairBytes

cle_rsa, _ = generateKeyPairBytes(key_size=2048)
ca_rsa = createSelfSignedRootCertFromBytes(
    pseudo="CA RSA", company="ACME", city="", region="", country_code="TG", email="",
    valid_days=3650, private_key_pem=cle_rsa)

hybride = createSignedCertHybrid(
    subject_public_key_pem=cle.public_key_pem, pseudo="alice", company="ACME",
    department="IT", city="Lomé", region="Maritime", country_code="TG",
    email="alice@acme.tg", valid_days=365, ca_private_key_pem=cle_rsa, ca_cert_pem=ca_rsa)
```

Une clé publique post-quantique dont la longueur n'est pas celle de la norme est refusée
(`PublicKeyLoadError`).

### CA post-quantique sans son certificat — `createSignedCertPQC`

Le nom de la CA est donné dans `ca_subject`. L'e-mail du sujet va dans le SAN. Pour une CA
créée par un autre logiciel, préférer `createSignedCertHybrid` : elle lit le nom et
l'identifiant de clé dans le certificat de la CA.

```python
from cheetahpki import createSignedCertPQC

ca = generateKeyPairPQC("ML-DSA-65")
cert_pem = createSignedCertPQC(
    subject_public_key_pem=cle.public_key_pem,
    pseudo="alice", company="ACME", department="IT",
    city="Lomé", region="Maritime", country_code="TG",
    email="alice@acme.tg", valid_days=365,
    ca_private_key_pem=ca.private_key_pem,
    ca_public_key_pem=ca.public_key_pem,          # pour l'AuthorityKeyIdentifier
    ca_subject={"common_name": "ACME Root PQC", "country_code": "TG",
                "company": "ACME"},
    ca_algorithm="ML-DSA-65",
    ocsp_url="http://ocsp.acme.tg",
    crl_url="http://crl.acme.tg/root.crl",
    alt_names=["alice.acme.tg"], ip_addresses=["10.0.0.5"],
)
# CA intermédiaire : is_ca=True, path_length=0
```

### Catalogue `PQC_ALGORITHMS`

Dictionnaire `{nom canonique -> métadonnées}` : `oid`, `family`, `type`
(`lattice`/`hash`), `nist_level`, `fips`, `experimental`, `oqs_names`,
`aliases`, `summary`, `public_key_size`. `resolve_pqc_algorithm("Dilithium3")` renvoie
`"ML-DSA-65"` ; `is_pqc_algorithm(name)` teste l'appartenance.

> ⚠ **OID Falcon provisoires** : FN-DSA (FIPS 206) n'est pas finalisé ; les OID
> utilisés (`1.3.9999.3.*`) sont ceux d'interopérabilité OQS et changeront.

### Passer de la 0.0.25 à la 0.1.0

1. **Garder une copie des clés.** Une clé privée ML-DSA ou SLH-DSA, ou une clé
   post-quantique avec mot de passe, écrite par la 0.1.0 ne sert plus avec la 0.0.25.
2. **Savoir d'où viennent les clés ML-DSA existantes.**

   | Clé créée par la 0.0.25 ou avant | Avec la 0.1.0 |
   |---|---|
   | Avec liboqs | Relue. Signer avec elle demande encore liboqs ; vérifier ne la demande plus |
   | Sans liboqs (repli Python) | Refusée. Elle n'a jamais été sûre : créer une nouvelle clé et remplacer ses certificats |

   ```python
   from cheetahpki import load_pqc_public_key_pem

   def vient_du_repli(cle_publique_pem):
       return len(load_pqc_public_key_pem(cle_publique_pem)[1]) == 6184
   ```

3. **Chercher ces noms dans son code.**

   | 0.0.25 | 0.1.0 |
   |---|---|
   | `PQC_BACKEND == "python_native"` | N'existe plus : `"cryptography"` ou `"liboqs"` |
   | `PQC_BACKEND == "liboqs"` avant d'utiliser ML-DSA | Inutile |
   | `cle.backend == "liboqs"` pour ML-DSA | `"cryptography"` |
   | `raw_secret_key` de ML-DSA : 2 560, 4 032 ou 4 896 octets | Graine de 32 octets |
   | `createSignedCertPQC` avec un `ca_algorithm` qui n'est pas celui de la clé | `ValueError` |
   | Signer avec une clé qui n'est pas celle du certificat de la CA, RSA et EC compris | `CertificateSigningError` |
   | `getCertificateInfo(...)["key_algorithm"] == "UNKNOWN"` | Nom de l'algorithme, à défaut son OID |
   | Signer avec une CA à clé RSA-PSS | `UnsupportedAlgorithmError` : le résultat était refusé par OpenSSL |

4. **Garder liboqs seulement** pour Falcon, SLH-DSA ou d'anciennes clés ML-DSA, en 0.17.0
   ou plus. La bibliothèque C n'est plus téléchargée toute seule.
5. **Anciennes clés avec mot de passe** : elles restent lisibles, mais le nom de
   l'algorithme n'y est pas protégé, et aucune fonction ne les convertit. Si quelqu'un a pu
   modifier le fichier, créer une nouvelle clé.

---

## Nouveautés 0.0.16

### KeyPairResult — paire de clés enrichie

`generateKeyPairBytesEx()` retourne un `KeyPairResult` (dataclass `frozen`) qui
contient à la fois les PEM, l'algorithme, la taille/courbe, le flag
`is_password_protected` (utile pour alimenter `KeyPair.is_password_protected`
côté Django) **et** le fingerprint SHA-256 de la clé publique — évite un
second chargement via `getPublicKeyFingerprintFromBytes`.

```python
from cheetahpki import generateKeyPairBytesEx, KeyPairResult

result: KeyPairResult = generateKeyPairBytesEx(
    algorithm="EC",
    curve="P-256",
    private_key_password="s3cret",
)

result.private_key_pem        # bytes
result.public_key_pem         # bytes
result.key_algorithm          # "EC"
result.key_size_or_curve      # "P-256"
result.is_password_protected  # True
result.fingerprint_sha256     # "DD:A2:..."
```

La fonction historique `generateKeyPairBytes()` reste inchangée et continue
de retourner `(priv_pem, pub_pem)` — **rétrocompatibilité totale**. Les
intégrations qui veulent les métadonnées enrichies basculent simplement vers
`generateKeyPairBytesEx`.

### Client OCSP — `checkOCSPStatus`

Client OCSP minimal (RFC 6960) basé uniquement sur `cryptography` et la
stdlib (`urllib`) — aucune dépendance HTTP tierce, ce qui simplifie le
packaging.

```python
from cheetahpki import checkOCSPStatus, OCSPCheckError

try:
    status, reason, this_update = checkOCSPStatus(
        cert_pem=user_cert_pem,           # bytes PEM du cert à vérifier
        ca_cert_pem=inter_ca_pem,         # bytes PEM de la CA émettrice
        ocsp_url="http://pki.example.org/ocsp/",
        timeout=10,                       # secondes
    )

    if status == "GOOD":
        print("Certificat valide selon le répondeur OCSP.")
    elif status == "REVOKED":
        print(f"Certificat révoqué — raison : {reason}")
    elif status == "UNKNOWN":
        print("Certificat inconnu du répondeur (vérifier la chaîne).")

except OCSPCheckError as exc:
    print(f"Échec OCSP : {exc}")
```

**Retour** : `(status: str, revocation_reason: str | None, this_update: datetime)`
où `status ∈ {"GOOD", "REVOKED", "UNKNOWN"}` et `revocation_reason` est l'une
des valeurs de `SUPPORTED_REVOCATION_REASONS` (ou `None` si non révoqué).

`OCSPCheckError` couvre : échec réseau, réponse OCSP malformée, statut non
SUCCESSFUL (MALFORMED_REQUEST, INTERNAL_ERROR, TRY_LATER, …) et **réponse non
prouvée**. Ne jamais traiter cette erreur comme un statut `GOOD`.

Avant de rendre un statut, la fonction vérifie :

- l'adresse (`http` ou `https`) et la taille de la réponse (64 Ko au plus) ;
- le signataire : la CA émettrice, ou un répondeur délégué dont le certificat
  est émis directement par elle, valide, avec l'usage `OCSPSigning` ;
- la signature : RSA (PKCS#1 v1.5 ou PSS), ECDSA, Ed25519 ou Ed448. SHA-1 et MD5 sont
  refusés ;
- le certificat concerné : numéro de série et empreintes de l'émetteur ;
- les dates `thisUpdate` et `nextUpdate` ;
- le nonce, s'il est renvoyé.

| Paramètre facultatif | Défaut | Rôle |
|---|---|---|
| `responder_cert_pem` | `None` | Certificat du répondeur délégué, s'il ne l'envoie pas. Mêmes contrôles. |
| `max_age_seconds` | `86400` | Âge maximal d'une réponse sans `nextUpdate`. |
| `clock_skew_seconds` | `300` | Écart d'horloge toléré. |

Limites : la révocation du certificat du répondeur délégué n'est pas contrôlée.
Si le répondeur ne renvoie pas le nonce, une ancienne réponse peut être rejouée
jusqu'à son `nextUpdate`.

### Profils d'extensions — `DEFAULT_EXTENSIONS_BY_PROFILE`

Les fonctions de signature `createSignedCertFromBytes` et
`createSignedInterCertFromBytes` acceptent désormais le paramètre optionnel
`extra_extensions` : une liste d'extensions X.509 supplémentaires injectées
avant la signature. Chaque élément est soit un `x509.ExtensionType`, soit
un tuple `(extension, critical: bool)`.

`DEFAULT_EXTENSIONS_BY_PROFILE` fournit 8 profils prêts à l'emploi (4 EKU historiques ci-dessous + 4 profils 0.0.22, voir plus bas) :

```python
from cheetahpki import (
    DEFAULT_EXTENSIONS_BY_PROFILE,
    createSignedCertFromBytes,
)

# Profils disponibles : "tls_server", "tls_client", "email_smime", "code_signing"
extras = DEFAULT_EXTENSIONS_BY_PROFILE["email_smime"]

cert_pem = createSignedCertFromBytes(
    public_key_pem=user_pub_pem,
    pseudo="alice", company="Acme", department="RH",
    city="Lomé", region="Maritime", country_code="TG",
    email="alice@acme.tg", valid_days=365,
    ca_private_key_pem=inter_priv_pem,
    ca_cert_pem=inter_cert_pem,
    extra_extensions=extras,
)
```

> **OID unique / remplacement (0.0.22)** : X.509 interdit deux extensions du
> même OID. Depuis 0.0.22, une extension de `extra_extensions` dont l'OID est
> déjà posé par défaut (KeyUsage, EKU `serverAuth+clientAuth`, SAN, AIA…)
> **remplace** l'extension par défaut. `NO_EXTENDED_KEY_USAGE` (importable depuis
> `cheetahpki`) retire l'EKU ; `x509.ExtendedKeyUsage([])` ne marche plus avec
> `cryptography` 51. Jusqu'à 0.0.21, cela levait
> « This extension has already been set ».

#### Profils 0.0.22 (X-Road, OCSP délégué, TSA)

| Profil | KeyUsage (critique) | EKU | Extensions en plus |
|--------|---------------------|-----|--------------------|
| `xroad_sign` | nonRepudiation seul | aucun | |
| `xroad_auth` | digitalSignature + keyEncipherment | clientAuth + serverAuth | |
| `ocsp_signing` | digitalSignature | OCSPSigning | `id-pkix-ocsp-nocheck` |
| `timestamping` | digitalSignature + nonRepudiation | timeStamping, **critique** | |

Deux façons équivalentes de les appliquer :

```python
from cryptography import x509
from cheetahpki import (
    DEFAULT_EXTENSIONS_BY_PROFILE, certificate_profile_kwargs,
    createSignedCertFromBytes,
)

csr = x509.load_pem_x509_csr(csr_pem)          # CSR d'un Security Server X-Road

# 1) via extra_extensions (fusion par OID)
cert_pem = createSignedCertFromBytes(
    public_key_pem=pub_pem, pseudo="", company="", department="", city="",
    region="", country_code="", email="", valid_days=730,
    ca_private_key_pem=inter_priv_pem, ca_cert_pem=inter_cert_pem,
    subject=csr.subject,                         # DN repris tel quel
    extra_extensions=DEFAULT_EXTENSIONS_BY_PROFILE["xroad_sign"],
)

# 2) via les paramètres explicites
cert_pem = createSignedCertFromBytes(
    ..., subject=csr.subject, **certificate_profile_kwargs("xroad_auth"),
)
# certificate_profile_kwargs(...) -> {"key_usage": KeyUsage | None,
#   "extended_key_usage": [OID] | [] | None, "extra_extensions": [...] | None}
```

Paramètres 0.0.22 (end-entity) :

- `key_usage: x509.KeyUsage | None` — posé **critique** à la place du KeyUsage
  déduit du type de clé.
- `extended_key_usage: list[ObjectIdentifier] | None` — `[]` = pas d'EKU ;
  `None` = `serverAuth + clientAuth` (0.0.21).
- `subject: x509.Name | None` — DN utilisé tel quel (pas de `build_subject_name`,
  pas de contrainte `C` = 2 lettres) ; `pseudo`/`company` deviennent facultatifs.

Priorité : défauts < `extra_extensions` < `key_usage` / `extended_key_usage`.

Pour ajouter votre propre profil :

```python
from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier

my_policy_oid = ObjectIdentifier("1.3.6.1.4.1.99999.1.1")
custom_profile = [
    (x509.CertificatePolicies([
        x509.PolicyInformation(my_policy_oid, None),
    ]), False),
]

cert_pem = createSignedCertFromBytes(..., extra_extensions=custom_profile)
```

---

## Exceptions

| Exception | Déclenchée quand |
|-----------|-----------------|
| `CertificateFileNotFoundError` | Fichier certificat introuvable. |
| `CertificateFileEmptyError` | Fichier certificat vide. |
| `CertificateLoadError` | Impossible de charger le certificat (format invalide). |
| `CertificateSaveError` | Impossible d'enregistrer le certificat, ou fichier existant sans `overwrite=True`. Si le certificat est déjà signé, il est dans l'attribut `certificate_pem` ; sinon `None`. |
| `CertificateSigningError` | Erreur lors de la signature du certificat. |
| `InvalidCertificateError` | Certificat structurellement invalide. |
| `CertificateDateError` | Dates de validité incohérentes. |
| `PrivateKeyFileNotFoundError` | Fichier de clé privée introuvable. |
| `PublicKeyFileNotFoundError` | Fichier de clé publique introuvable. |
| `PrivateKeyLoadError` | Impossible de charger la clé privée (format, mot de passe…). |
| `PublicKeyLoadError` | Impossible de charger la clé publique. |
| `InvalidKeySizeError` | Taille de clé RSA invalide (acceptées : 2048, 4096). |
| `KeyPairGenerationError` | Erreur générale lors de la génération de la paire. |
| `KeySaveError` | Impossible d'enregistrer la clé, ou fichier existant sans `overwrite=True`. |
| `DirectoryCreationError` | Impossible de créer le répertoire de sortie. |
| `UnsupportedAlgorithmError` | Algorithme ou courbe non supporté (voir `SUPPORTED_ALGORITHMS`, `SUPPORTED_CURVES`). |
| `OCSPCheckError` *(0.0.16)* | Échec d'une vérification OCSP — réseau, réponse malformée, statut non SUCCESSFUL, signature, signataire, certificat ou dates refusés. |

---

## Changelog

À partir de la 0.0.25 : [CHANGELOG.md](CHANGELOG.md).

### 0.0.24 (2026-11-04)

Certificat de CA intermédiaire (`createSignedInterCertFromBytes` / `createSignedInterCert`)
aligné sur RFC 5280. **Changement de comportement** pour les nouvelles CA intermédiaires
(les certificats déjà émis ne changent pas) ; signature des fonctions inchangée.

- **BasicConstraints critique** (§4.2.1.9 : « MUST » pour un certificat de CA) et
  **KeyUsage critique** (§4.2.1.3 : « SHOULD »). Ils étaient non critiques : le
  vérificateur strict de `cryptography` refusait la chaîne.
- **Plus d'ExtendedKeyUsage** sur la CA intermédiaire. Elle portait `serverAuth` +
  `clientAuth`, ce qui, chez les vérificateurs qui imbriquent les EKU (CryptoAPI, Go,
  NSS…), rendait invalides les certificats émis en dessous pour un autre usage :
  signature X-Road (sans EKU), répondeur OCSP (`OCSPSigning`), TSA (`timeStamping`).
  Pour restreindre volontairement une CA, passer `x509.ExtendedKeyUsage([...])` dans
  `extra_extensions`.
- Tests : `tests/test_ca_extensions_0024.py` (8 tests, dont la validation d'une chaîne
  racine → intermédiaire → certificat `xroad_auth` par `cryptography.x509.verification`).

### 0.0.23 (2026-11-03)

Assainissement des dépendances — aucun changement d'API ni de comportement.

- **`djangorestframework` retiré de `install_requires`** : il n'est importé nulle
  part dans le paquet, mais tirait Django chez tout utilisateur de la bibliothèque.
- **Plancher de sécurité `cryptography>=50.0.0`** (au lieu de `>=43.0.3`) : toutes
  les versions antérieures portent des avis connus (PYSEC-2026-1284/2141/35/3552/
  3553/3554, GHSA-537c-gmf6-5ccf). Suite de tests verte avec 50.0.0 et 50.0.2.
- **Extras** : `[pqc]` → `liboqs-python>=0.14` (le module `oqs` importé par `pqc`
  n'était déclaré nulle part) ; `[test]` → `pytest>=8`.
- **Nouveaux fichiers** `requirements.txt` et `requirements-dev.txt`.
- Classifiers Python 3.12 / 3.13 ajoutés (déjà supportés).

### 0.0.22 (2026-11-03)

Profils de certificat réglables — préalable à l'interopérabilité **X-Road**
(chantier 55 de vXtend-PKI-v2, `docs/interop-xroad.md`, Lot 1).

- **Nouveaux paramètres optionnels** sur `createSignedCertFromBytes`,
  `createSignedCert` et `createSignedCertHybrid` (défaut = comportement 0.0.21) :
  - `key_usage: x509.KeyUsage | None` (posé critique) ;
  - `extended_key_usage: list[ObjectIdentifier] | None` — une liste vide = **pas d'EKU** ;
  - `subject: x509.Name | None` — DN repris tel quel (ex. `csr.subject`), sans
    `build_subject_name` ni contrainte `C` = 2 lettres (`serialNumber`,
    identifiant d'instance X-Road… conservés).
  - `createSignedCertHybrid` accepte aussi `extra_extensions` (encodage DER via
    `ExtensionType.public_bytes()`).
- **`extra_extensions` : remplacement par OID** (y compris
  `createSignedInterCertFromBytes`) — une extension dont l'OID existe dans les
  défauts remplace celle-ci au lieu de lever « This extension has already been
  set ». `x509.ExtendedKeyUsage([])` retire l'EKU.
- **Nouveaux profils** dans `DEFAULT_EXTENSIONS_BY_PROFILE` : `xroad_sign`
  (nonRepudiation seul, sans EKU), `xroad_auth` (digitalSignature +
  keyEncipherment, clientAuth + serverAuth), `ocsp_signing` (digitalSignature,
  OCSPSigning, `id-pkix-ocsp-nocheck`), `timestamping` (digitalSignature +
  nonRepudiation, EKU timeStamping critique).
- **Nouveaux exports** : `certificate_profile_kwargs`, `merge_extensions`,
  `SUPPORTED_CERTIFICATE_PROFILES`.
- **Tests** : `tests/test_profiles_0022.py` (27 tests : KU/EKU par profil sur les
  chemins `cryptography` et DER hybride, rétrocompatibilité, reprise d'un DN avec
  `serialNumber` et `C` non standard). Lancer : `python -m pytest tests/`.
- Réintègre dans le dépôt `revokeCert` (0.0.21, publié jusqu'ici uniquement via
  l'archive vendorisée de vXtend).

> Rétro-compatible 0.0.21 : un appel sans les nouveaux paramètres produit le
> même certificat. Seul changement observable : un `extra_extensions` portant un
> OID déjà posé, qui levait une erreur, est désormais accepté (remplacement).

### 0.0.21 (2026-06)

- **`revokeCert(...)`** : wrapper de révocation — charge la CRL courante, ajoute
  l'entrée (numéro de série, date, motif) et re-signe la CRL.

### 0.0.20 (2026-06-01)

Normalisation du **sujet (DN)** et du **SubjectAltName** — alignement RFC 5280,
corrige des défauts communs aux trois émetteurs (`createSignedCert`,
`createSignedInterCert`, `createSelfSignedRootCert`) **et** au moteur DER PQC.

- **L'e-mail devient optionnel.** Un `email=""` (ou absent) est désormais
  accepté ; il n'est validé que s'il est fourni. Auparavant tout émetteur levait
  `ValueError: Adresse email invalide` sur un e-mail vide.
- **L'e-mail quitte le DN.** L'attribut `emailAddress` (`1.2.840.113549.1.9.1`)
  n'est plus placé dans le sujet — il est **déprécié par la RFC 5280 §4.1.2.6**.
  Lorsqu'un e-mail est fourni, il figure uniquement dans le **SAN `rfc822Name`**.
- **Plus de RDN vides dans le DN.** Les composants vides (`ST`, `L`, `OU`, …) ne
  sont plus émis : fini les sujets du type `…,L=,ST=,C=TG`. Le pays (`C`) n'est
  inclus que s'il fait **exactement 2 lettres** (sinon omis au lieu de planter
  avec « Attribute's length must be >= 2 and <= 2, but it was 0 ») et est
  normalisé en majuscules.
- **SAN posé seulement s'il est non vide.** Sans e-mail ni `alt_names`/
  `ip_addresses`, l'extension SAN n'est plus ajoutée (un SAN vide est invalide).
- Nouveau module interne `cheetahpki/_name.py` : `build_subject_name(...)`,
  `build_san_general_names(...)` (et `is_valid_email`), partagé par les émetteurs.

> **Impact** : le DN des certificats nouvellement émis change (e-mail retiré,
> champs vides supprimés). Les certificats déjà émis ne sont pas affectés.
> Aucune signature de fonction publique ne change. Rétro-compatible 0.0.19.

### 0.0.19 (2026-05-31)

- **`createSignedCertHybrid(...)`** : émet un certificat X.509 dont le **sujet**
  porte une clé post-quantique (ML-DSA / Falcon / SLH-DSA), signé par une CA dont
  la clé peut être **classique** (RSA / EC / Ed25519 / Ed448) **ou** PQC. Le TBS
  est encodé en DER (car `cryptography` refuse une clé sujet PQC dans
  `CertificateBuilder`) puis signé avec la clé de la CA ; l'algorithme de
  signature suit la CA, la clé du sujet reste indépendante (RFC 5280). `issuer`
  et AuthorityKeyIdentifier dérivés de `ca_cert_pem`. Cas d'usage : une CA
  intermédiaire classique signe une feuille post-quantique. Rétro-compatible 0.0.18.

### 0.0.18 (2026-05-30)

- **Module post-quantique `cheetahpki.pqc`.** Support des schémas de signature
  PQC normalisés par le NIST : **ML-DSA** (FIPS 204 — ML-DSA-44/65/87),
  **Falcon** (FN-DSA, FIPS 206 *draft* — Falcon-512/1024) et **SLH-DSA**
  (FIPS 205 — variantes SHA2 et SHAKE). Stratégie en deux couches : backend
  `liboqs` (production, tous les algorithmes) ou fallback Python natif
  (ML-DSA-65 uniquement, RECHERCHE — interne-cohérent, non interopérable).
- **`generateKeyPairPQC(algorithm, private_key_password=None)`** → `PQCKeyPairResult`
  (clé publique SPKI PEM, clé privée PKCS#8 PEM ou conteneur chiffré
  PBKDF2-SHA256 + AES-256-GCM).
- **`createSignedCertPQC(...)`** : certificat X.509 (RFC 5280) signé par une CA
  à clé PQC. Le TBSCertificate est encodé en DER par la bibliothèque (puisque
  `cryptography` ne signe pas encore avec une clé PQC), puis signé via le
  backend PQC. Extensions BasicConstraints, KeyUsage, EKU, SAN, SKI, AKI, AIA,
  CRLDP. Mode CA intermédiaire (`is_ca`, `path_length`).
- **Helpers** : `PQCSigner`, `list_pqc_algorithms()`, `resolve_pqc_algorithm()`,
  `is_pqc_algorithm()`, `load_pqc_public_key_pem()`, `load_pqc_private_key_pem()`.
- **Constantes** : `PQC_ALGORITHMS` (catalogue + métadonnées : OID, famille,
  niveau NIST, FIPS), `SUPPORTED_PQC_ALGORITHMS`, `PQC_AVAILABLE`, `PQC_BACKEND`.

### 0.0.17 (2026-05-20)

- **Correctif : `generateCsr()` supporte Ed25519 et Ed448.** Ajout du helper
  interne `_hash_for_key(private_key)` qui retourne `None` pour les clés
  Edwards (`Ed25519PrivateKey`, `Ed448PrivateKey`) et `hashes.SHA256()` pour
  RSA / ECDSA. Sans ce correctif, signer une CSR avec une clé Ed25519 / Ed448
  levait `ValueError: "Algorithm must be None when signing via ed25519 or
  ed448"` (issue 046 vXtend).
- **Rétrocompatibilité totale** : la signature publique de `generateCsr()`
  est inchangée. Les appels existants avec des clés RSA / ECDSA continuent
  d'utiliser SHA-256 — aucun comportement modifié pour ces algorithmes.
- Bump version `__version__ = "0.0.17"`, `setup.py VERSION = "0.0.17"`.

### 0.0.16 (2026-05-15)

- **Nouveau : `checkOCSPStatus()`** — client OCSP léger RFC 6960. Retourne
  `(status, revocation_reason, this_update)`. Aucune dépendance HTTP tierce
  (`urllib` stdlib + `cryptography.x509.ocsp`). Voir
  [Client OCSP — checkOCSPStatus](#client-ocsp--checkocspstatus).
- **Nouveau : `KeyPairResult` + `generateKeyPairBytesEx()`** — dataclass
  `frozen` exposant `private_key_pem`, `public_key_pem`, `key_algorithm`,
  `key_size_or_curve`, `is_password_protected`, `fingerprint_sha256`. Permet
  d'alimenter directement les champs Django `KeyPair.is_password_protected`
  et `KeyPair.fingerprint_sha256` sans rechargement.
- **Nouveau : paramètre `extra_extensions`** sur `createSignedCertFromBytes`
  et `createSignedInterCertFromBytes` — injection d'extensions X.509 custom
  (typiquement issues d'un `CertificateTemplate` côté Django).
- **Nouveau : `DEFAULT_EXTENSIONS_BY_PROFILE`** — 4 profils EKU prêts à
  l'emploi : `tls_server`, `tls_client`, `email_smime`, `code_signing`.
- **Nouveau : `OCSPCheckError`** — exception dédiée pour les échecs OCSP
  (réseau, réponse malformée, statut non SUCCESSFUL).
- **Nettoyage : suppression complète des `backend=default_backend()`** dans
  `generateKeyPair.py`, `createSignedInterCert.py`, `generateCRL.py`.
  L'API moderne de `cryptography` (>= 3.x) gère le backend implicitement.
  Effet : `python -W error -c "import cheetahpki"` ne lève plus aucun
  `CryptographyDeprecationWarning`. Corrige aussi un `NameError` latent
  dans `createSignedInterCertFromBytes` (l'import `default_backend` manquait).
- **Rétrocompatibilité** : `generateKeyPairBytes()` continue de retourner
  `(priv_pem, pub_pem)`. Toutes les anciennes signatures restent valides ;
  les nouveaux paramètres (`extra_extensions`) sont optionnels.
- Bump version `__version__ = "0.0.16"`, `setup.py VERSION = "0.0.16"`.

### 0.0.14 (2026-04-24)

- **Nouveau : API *bytes-first*** — variantes `*FromBytes` pour toutes les primitives de signature et d'extraction :
  - `createSelfSignedRootCertFromBytes(..., private_key_pem: bytes, ...) -> bytes`
  - `createSignedCertFromBytes(..., public_key_pem: bytes, ca_private_key_pem: bytes, ca_cert_pem: bytes, ...) -> bytes`
  - `createSignedInterCertFromBytes(..., public_key_pem: bytes, ca_private_key_pem: bytes, ca_cert_pem: bytes, ...) -> bytes`
  - `get_owner_from_bytes(cert_pem: bytes)`, `get_serial_number_from_bytes(...)`, `get_validity_start_from_bytes(...)`, `get_validity_end_from_bytes(...)`
- **Objectif** : permettre aux backends qui stockent les clés privées dans HashiCorp Vault / AWS KMS / HSM de signer sans jamais matérialiser le PEM sur disque.
- Les fonctions historiques (chemin de fichier) sont conservées et délèguent désormais à leur variante bytes — aucune régression.
- Bump version `__version__ = "0.0.14"`.

### 0.0.13 (2026-04-21)

- **Nouveau : `generateCRL`** — publication de CRL signée (RFC 5280) avec entrées `CRLRevocationEntry` (serial, date, raison). Export PEM + DER. Le DER est directement diffusable via HTTP (`Content-Type: application/pkix-crl`).
- **Nouveau : `getCertificateInfo`** — extraction consolidée des métadonnées d'un certificat : CN, DN, émetteur, serial (int + hex), validity, algo, courbe, fingerprints (cert + clé), SAN, AIA, CRL DP, BasicConstraints, KeyUsage, is_expired, is_ca. Conçu pour alimenter directement les champs d'un modèle Django `Certificate`.
- **`createSignedCert` / `createSignedInterCert`** : ajout des paramètres optionnels `ocsp_url`, `ca_issuers_url`, `crl_url` — injectent les extensions `AuthorityInformationAccess` (AIA/OCSP + CA_ISSUERS) et `CRLDistributionPoints`. Rétrocompatibilité totale : paramètres absents → extensions non injectées.
- **Export de `SUPPORTED_REVOCATION_REASONS`** dans `__init__.py`.

### 0.0.12 (2026-04-20)

- Ajout du support ECDSA P-256, P-384, P-521 dans `generateKeyPair()`.
- Ajout du support Ed25519 et Ed448.
- Format PKCS8 pour les clés EC/Ed* (TraditionalOpenSSL conservé pour RSA — compatibilité maximale).
- Export de `SUPPORTED_ALGORITHMS` et `SUPPORTED_CURVES` dans `__init__.py`.
- Ajout de `createSignedInterCert`, `generateCsr`, `parseCsr`.
- Réécriture complète des docstrings et messages d'erreur en français.

### 0.0.11 (précédent)

- RSA uniquement (2048 / 4096 bits).
- Fonctions de base : génération de clés, certificats auto-signés, certificats signés par CA.
- Vérification de validité, extraction d'infos, empreintes.

---

## Licence

MIT — Développé par Michel KPEKPASSI dans le cadre du projet vXtend PKI.
