# Journal des modifications

L'historique jusqu'à la 0.0.24 est dans le `README.md`.

## Non publié

### Ruptures
- **OCSP** : `checkOCSPStatus` lève `OCSPCheckError` quand la réponse n'est pas
  prouvée (signature, signataire, certificat concerné, dates, nonce), quand la CA
  fournie n'a pas émis le certificat, ou quand l'adresse n'est ni `http` ni `https`.
  Avant, une réponse falsifiée était acceptée. Aucune option ne désactive ces
  contrôles. Si le répondeur n'envoie pas son certificat : `responder_cert_pem`.

### Ajouts
- Tests de référence du comportement de la 0.0.24, avec un répondeur OCSP local.
- Tests automatiques sur GitHub (Linux et Windows, Python 3.11 à 3.13) et `pip-audit`.
- `checkOCSPStatus` : `responder_cert_pem`, `max_age_seconds`, `clock_skew_seconds`.

### Changements
- Clés post-quantiques avec mot de passe : 600 000 tours PBKDF2 (200 000 avant).
  Les anciennes clés restent lisibles. À la lecture, moins de 100 000 ou plus de
  5 000 000 tours : `PrivateKeyLoadError`.
- La requête OCSP contient un nonce de 32 octets.
- README : l'installation cite une version, plus la branche `main` seule.

### Retraits
- `test.py` à la racine : il importait une fonction qui n'existe plus.
