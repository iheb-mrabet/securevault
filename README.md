# SecureVault

SecureVault est une application locale de gestion de notes confidentielles. Chaque utilisateur peut créer, consulter et exporter ses propres notes. Un administrateur peut gérer les comptes.

## Premier lancement

Depuis la racine du dépôt, avec Python 3.11 et un environnement virtuel actif, exécuter les commandes suivantes.

```sh
python -m pip install -r requirements.txt
python scripts/generate_config.py
python run.py
```

Ouvrir [SecureVault](http://127.0.0.1:8765) et créer un compte. Pour créer un administrateur, exécuter séparément `python scripts/create_admin.py` dans le même environnement.

La configuration initiale crée trois clés dans `.env`. Conserver ce fichier en lieu sûr. La perte de la clé de chiffrement empêche la lecture des anciennes notes. Pour les lancements suivants, seule la commande `python run.py` est nécessaire.

## Vérifier un export

1. Créer une note, puis télécharger son export JSON.
2. Coller le document dans **Vérifier HMAC** et lancer la vérification.
3. Modifier la valeur de `note_id` dans une copie et répéter la vérification. La copie doit être refusée.

Argon2id protège les mots de passe. AES-256-GCM chiffre le titre et le contenu des notes. Le HMAC-SHA256 permet de vérifier les exports avec une clé distincte.

Le serveur écoute uniquement sur l’interface locale en HTTP. Le [rapport technique](docs/rapport.pdf) détaille les contrôles d’accès, les essais et les limites du déploiement.
