# Journal des modifications

L'historique jusqu'à la 0.0.24 est dans le `README.md`.

## Non publié

### Ajouts
- Tests de référence du comportement de la 0.0.24, avec un répondeur OCSP local.
- Tests automatiques sur GitHub (Linux et Windows, Python 3.11 à 3.13) et `pip-audit`.

### Changements
- README : l'installation cite une version, plus la branche `main` seule.

### Retraits
- `test.py` à la racine : il importait une fonction qui n'existe plus.
