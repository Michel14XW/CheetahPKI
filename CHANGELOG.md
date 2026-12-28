# Journal des modifications

L'historique jusqu'à la 0.0.24 est dans le `README.md`.

## 0.1.0 (non publiée)

Ferme les quatre défauts post-quantiques annoncés dans la 0.0.25. Guide : « Passer de la
0.0.25 à la 0.1.0 » dans le `README.md`.

### Ruptures
- **ML-DSA passe par `cryptography`**, sans liboqs. `backend` vaut `"cryptography"` et
  `raw_secret_key` est la graine de 32 octets, au lieu de la clé développée. Une clé
  privée ML-DSA écrite par cette version ne sert pas avec la 0.0.25.
- **Repli Python retiré.** Sans liboqs, `generateKeyPairPQC` donnait une clé ni sûre ni
  lisible ailleurs, annoncée `is_experimental=False`. Ces clés sont refusées
  (`UnsupportedAlgorithmError`) : les remplacer, avec leurs certificats.
- **`PQC_BACKEND`** : `"liboqs"`, `"cryptography"` ou `"none"`. `"python_native"`
  n'existe plus.
- **Anciennes clés ML-DSA créées par liboqs** : relues, mais signer avec elles demande
  encore liboqs. Leurs signatures se vérifient sans elle.
- **Longueur des clés publiques post-quantiques** : `createSignedCertHybrid` et
  `createSignedCertPQC` lèvent `PublicKeyLoadError` si elle n'est pas celle de la norme.
  Une CA classique certifiait 14 octets quelconques comme une clé ML-DSA-65.
  `PQCSigner.verify` répond `False`.
- **Clés post-quantiques mal formées** : un surplus, un paramètre ou un nombre de bits en
  trop est refusé (`PublicKeyLoadError`, `PrivateKeyLoadError`), comme une clé ML-DSA dont
  la graine et la forme développée ne sont pas la même clé.
- `createSignedCertPQC` lève `ValueError` si la clé de la CA n'est pas du type annoncé
  par `ca_algorithm`. Avant, le certificat produit était faux.
- **Clés post-quantiques avec mot de passe** : nouveau format, illisible par la 0.0.25 et
  avant. Le nom de l'algorithme y est protégé : changer `ML-DSA-65` en `ML-DSA-87` dans
  le fichier passait inaperçu. Les anciennes clés restent lisibles, sans cette protection.
- **Clé privée SLH-DSA** en clair : format de la RFC 9909, lu par OpenSSL. L'ancien reste
  lisible ici ; la 0.0.25 ne lit pas le nouveau.
- `PQC_ALGORITHMS[...]["oqs_names"]` ne contient plus les noms Dilithium et SPHINCS+,
  incompatibles avec les normes. Les alias comme `"Dilithium3"` sont toujours acceptés.

- **La clé de la CA doit être celle de son certificat.** `createSignedCert`,
  `createSignedInterCert`, leurs variantes en mémoire, `createSignedCertHybrid`,
  `generateCRL` et `revokeCert` lèvent sinon `CertificateSigningError`, sans rien écrire.
  `createSignedCertPQC` fait de même si `ca_public_key_pem` est donné. Avant, le certificat
  ou la CRL sortait sans erreur, mais personne ne pouvait le vérifier.

- **CA à clé RSA-PSS** : refusée (`UnsupportedAlgorithmError`). Le certificat sortait signé en
  PKCS#1 v1.5, et OpenSSL le refusait. Une clé RSA ordinaire n'est pas concernée.

### Corrections
- **`getCertificateInfo` plantait sur tout certificat qui a un nom DNS**
  (`AttributeError`). **La 0.0.25 et les versions d'avant ont ce défaut** : passer à la
  0.1.0 pour lire ces certificats.
- **CA créée par un autre logiciel** : si l'identifiant de clé (SKI) de son certificat n'est
  pas le SHA-1 de sa clé, OpenSSL refusait les certificats et les CRL
  (« unable to get local issuer certificate », « unable to get certificate CRL »).
  L'identifiant est maintenant repris du certificat de la CA. **Les versions précédentes
  ont ce défaut.** Rien ne change pour les CA créées par CheetahPKI.
- `get_owner` et `get_owner_from_bytes` plantaient (`IndexError`) sur un certificat sans nom
  commun. Ils rendent `""`.
- `generateCsr` levait `ValueError` sans `alt_names` ni `ip_addresses`, pourtant facultatifs.
- `parseCsr` rend l'e-mail placé dans les noms alternatifs, si le sujet n'en a pas.
- `getCertificateInfo` et `getPublicKeyFingerprint` plantaient sur une clé SLH-DSA ou Falcon.
  `getCertificateInfo` lit aussi le reste du certificat si l'algorithme est inconnu :
  `key_algorithm` et `signature_algorithm` donnent alors son nom, à défaut son OID, au lieu
  de `"UNKNOWN"` et `"Unknown OID"`.
- Mauvais mot de passe : une fois sur 256, l'erreur disait « contenu illisible ». Elle dit
  toujours « mot de passe incorrect ou clé abîmée ». Une telle clé n'a jamais été acceptée.
- `parseCsr` rendait les adresses IP sous la forme `<IPAddress(value=10.0.0.5)>`. Il rend
  `10.0.0.5`, que `createSignedCert` accepte.
- **`import cheetahpki` ne charge plus liboqs-python**, qui téléchargeait et compilait la
  bibliothèque C si elle manquait, puis arrêtait le programme en cas d'échec. Il est
  chargé au premier usage de Falcon ou de SLH-DSA, ou en lisant `PQC_BACKEND`, seulement
  si la bibliothèque C est déjà là. Elle doit donc être installée à part.

### Ajouts
- **Une CA ML-DSA signe aussi avec les fonctions ordinaires** : `createSelfSignedRootCert`,
  `createSignedInterCert`, `createSignedCert`, leurs variantes en mémoire, `generateCRL`
  et `revokeCert`, avec ou sans mot de passe. `generateCsr` accepte aussi un objet clé
  ML-DSA. `getCertificateInfo` donne le nom de
  l'algorithme. Une réponse OCSP signée en ML-DSA reste refusée.
- Lecture des clés privées écrites en clair par OpenSSL : ML-DSA par toutes les fonctions,
  SLH-DSA par les fonctions post-quantiques. Avec mot de passe : ML-DSA seulement, si le
  fichier contient la graine seule. Le `README.md` donne la commande de conversion.
- `PQC_ALGORITHMS` : `public_key_size`, en octets.
- CI : tests avec la vraie liboqs 0.17.0, sur les 11 algorithmes, et vérification des
  certificats ML-DSA et SLH-DSA par OpenSSL 3.5 ou plus.

## 0.0.25 (2026-12-28)

**Reste ouvert ici, corrigé en 0.1.0**, seulement pour le post-quantique :
- sans `liboqs`, `createSignedCertHybrid` peut certifier une clé qui n'en est pas une ;
- une clé du repli Python, sans sécurité, s'annonce `is_experimental=False` ;
- si `liboqs-python` est installé sans la bibliothèque C, `import cheetahpki` la
  télécharge et la compile, et peut arrêter le programme ;
- dans une clé post-quantique avec mot de passe, le nom de l'algorithme n'est pas
  protégé : `ML-DSA-65` changé en `ML-DSA-87` passe inaperçu.

Avec la 0.0.25, ne pas utiliser les fonctions post-quantiques en production sans
`liboqs`, et installer la bibliothèque C avant `liboqs-python`.

### Ruptures
- **OCSP** : `checkOCSPStatus` lève `OCSPCheckError` quand la réponse n'est pas
  prouvée (signature, signataire, certificat concerné, dates, nonce), quand la CA
  fournie n'a pas émis le certificat, ou quand l'adresse n'est ni `http` ni `https`.
  Avant, une réponse falsifiée était acceptée. Aucune option ne désactive ces
  contrôles. Si le répondeur n'envoie pas son certificat : `responder_cert_pem`.
- **Fichiers de clés** : la clé privée écrite par `generateKeyPair` n'est lisible que
  par le compte qui l'a créée (mode 600, liste d'accès fermée sous Windows), et le
  dossier créé est en mode 700. Un service qui lit ces fichiers, clé publique
  comprise, sous un autre compte doit recevoir les droits explicitement.
- **`uid`** : lettres, chiffres, espace et `. _ - @ +`. Un chemin lève `ValueError`.
  Pour ranger par dossier, utiliser `key_directory`.
- **Clés RSA avec mot de passe** : format PKCS8, en-tête `BEGIN ENCRYPTED PRIVATE KEY`
  au lieu de `BEGIN RSA PRIVATE KEY`. Un programme qui cherche l'ancien en-tête doit
  être adapté. Les clés sans mot de passe ne changent pas, et les anciennes restent
  lisibles ; le README explique comment les rechiffrer.
- **Fichier existant** : `generateKeyPair`, `createSelfSignedRootCert`,
  `createSignedInterCert` et `createSignedCert` ne remplacent plus une clé ou un
  certificat. Elles lèvent `KeySaveError` ou `CertificateSaveError`, sauf avec
  `overwrite=True`. Un renouvellement qui garde le même nom de fichier doit l'ajouter.
  Les CRL sont toujours remplacées.
- **`pseudo`** : sans `output_filename`, il sert de nom de fichier et ne peut plus
  contenir `/`, `\`, `:` ni leurs principales imitations Unicode, ni caractère de
  contrôle, invisible ou qui inverse le sens de lecture (`ValueError`). Deux lettres
  d'alphabets différents peuvent encore se ressembler. `../ca/inter` remplaçait le
  certificat de la CA intermédiaire. Sous Windows, `* ? < > |` et les guillemets sont
  refusés avant de signer : le certificat était signé, puis perdu. Pour `*.exemple.tg`,
  donner `output_filename`.
- **Mot de passe vide** : `""` lève `ValueError` à la création d'une clé. Il donnait une
  clé en clair. `None` veut dire « sans mot de passe ».

### Corrections
- `import cheetahpki` échouait avec `cryptography` 51, y compris pour la 0.0.24.
  Les versions acceptées vont de 50.0.0 à 51.x. Pour retirer l'EKU par
  `extra_extensions`, utiliser `NO_EXTENDED_KEY_USAGE` : `cryptography` 51 refuse
  `x509.ExtendedKeyUsage([])`. `extended_key_usage=[]` ne change pas.
- Une archive `.tar.gz` du dépôt installait le code de la 0.0.19, faille OCSP comprise,
  sous le numéro 0.0.24 : `build/` était suivi par git.
- **Clé privée dans les messages d'erreur** : une clé mal coupée, ou donnée à la place
  d'un chemin, d'un dossier ou d'un `uid`, avec ou sans sa ligne `BEGIN`, pouvait se
  retrouver en entier dans l'erreur, donc dans un journal. Les erreurs de lecture et
  d'écriture donnent maintenant un motif fixe, sans contenu, nom ni chemin, et l'erreur
  d'origine n'y reste pas attachée. Un algorithme, une courbe, un hash, un profil ou une
  adresse IP refusés ne sont plus cités non plus ; l'adresse OCSP l'est encore. Les types
  d'exception ne changent pas, sauf `UnicodeEncodeError`, qui devient `ValueError`. Un
  programme qui cherche un texte précis dans le message, ou lit `filename`, doit être
  adapté.
- Un mot de passe avec un caractère invalide en UTF-8 lève `ValueError` à la création et
  `PrivateKeyLoadError` à la lecture. L'erreur contenait le mot de passe en entier.
- Windows : un antivirus ou une indexation qui ouvre un fichier dès sa création faisait
  échouer l'écriture (`WinError 32`). Renommer et effacer sont repris pendant 0,8 s au
  plus, puis la vraie erreur est levée.
- Une clé post-quantique en PEM sur une seule ligne est lue, comme les autres clés.
- **Ancienne clé perdue** : `generateKeyPair` prépare les deux fichiers à côté avant de
  toucher aux anciens. Si l'écriture échoue (disque plein, fichier tenu ouvert par un
  autre programme), l'ancienne paire reste en place. Deux générations simultanées dans le
  même dossier passent l'une après l'autre ; elles pouvaient laisser la clé privée de
  l'une avec la clé publique de l'autre.
- **Arrêt brutal** (`kill`, coupure) pendant `generateKeyPair` : la clé privée n'est
  jamais perdue, mais la clé publique peut être seule, ou être la nouvelle alors que la
  clé privée est l'ancienne. L'appel suivant, sans `overwrite`, refuse et dit quoi faire ;
  le README donne la commande pour recalculer la clé publique. Il peut rester des
  fichiers `cheetahpki-*.tmp`, aussi protégés que les clés : les supprimer.
- Windows : pendant l'écriture d'une paire, un fichier `cheetahpki.lock` sert de verrou
  dans le dossier, puis s'efface. Ne pas donner ce nom à un autre fichier.
- Le fichier de clé publique, les certificats et les CRL ne suivent plus un lien
  symbolique : le lien est remplacé par le fichier. Une CRL n'est plus jamais lisible à
  moitié écrite, et l'ancienne reste en place si l'écriture échoue. Un fichier remplacé
  garde son mode (644 par exemple), mais pas son propriétaire ni, sous Windows, une liste
  d'accès posée à la main : donner ces droits sur le dossier.
- `checkOCSPStatus` accepte une signature RSA-PSS avec SHA-256, SHA-384 ou SHA-512.
  SHA-1 reste refusé, y compris dans MGF1.

### Ajouts
- `CertificateSaveError.certificate_pem` : le certificat déjà signé quand son
  enregistrement échoue (dossier impossible, nom trop long, disque plein). Il était perdu.
- `NO_EXTENDED_KEY_USAGE`.
- `overwrite` sur les quatre fonctions qui écrivent une clé ou un certificat.
- `UserWarning` quand `generateKeyPair` enregistre une clé sans mot de passe.
- Tests de référence du comportement de la 0.0.24, avec un répondeur OCSP local.
- Tests automatiques sur GitHub (Linux et Windows, Python 3.11 à 3.13, `cryptography` 50
  et 51), sur le paquet installé depuis une archive du dépôt, et `pip-audit`.
- `checkOCSPStatus` : `responder_cert_pem`, `max_age_seconds`, `clock_skew_seconds`.

### Changements
- Option `[pqc]` : `liboqs-python>=0.17.0` (0.14 avant). Jusqu'à 0.16.0.1, une signature
  ML-DSA falsifiée était acceptée avec une clé publique trop courte. La bibliothèque C
  doit être en 0.17.0 aussi.
- La clé privée n'apparaît plus dans l'affichage de `KeyPairResult` et de
  `PQCKeyPairResult`.
- Clés RSA, EC, Ed25519 et Ed448 avec mot de passe : 600 000 tours PBKDF2 (2 048 avant
  pour EC et Ed*, un seul tour de MD5 pour RSA). Le format PKCS8 ne change pas, les
  anciennes clés restent lisibles. Chaque lecture prend une fraction de seconde de plus.
- PEM écrits en lignes de 64 caractères partout (76 avant pour le post-quantique).
- Clés post-quantiques avec mot de passe : 600 000 tours PBKDF2 (200 000 avant).
  Les anciennes clés restent lisibles. À la lecture, moins de 100 000 ou plus de
  5 000 000 tours : `PrivateKeyLoadError`.
- La requête OCSP contient un nonce de 32 octets.
- README : installation depuis ce dépôt seulement, et comment figer une version.

### Retraits
- Du dépôt : `build/`, `dist/`, `cheetahpki.egg-info/`, `cheetahpki-0.0.12/` et
  `cheetahpki-0.0.13/`. Une adresse qui vise `dist/` sur `main` ne marchera plus ; ces
  fichiers restent dans l'historique. `.gitignore` écarte aussi clés et certificats.
- `test.py` à la racine : il importait une fonction qui n'existe plus.
