# Procédure « révoquer d'abord, purger ensuite » (F4)

## Pourquoi cet ordre

Un secret poussé dans Git doit être considéré comme **déjà compromis** : clones, forks, caches, journaux de CI.
Réécrire l'historique ne fait disparaître le secret que de **notre** copie. Si on purge sans révoquer, la
valeur fuitée reste valable partout où elle a été copiée. On rend donc d'abord la valeur inutile, puis on
nettoie.

## Secrets concernés

| Secret | Où il était | Ce qu'il permettait |
|--------|-------------|---------------------|
| clé de signature JWT | `app/meditrack/config.py`, commit initial | fabriquer un jeton pour n'importe quel compte, admin compris |
| mot de passe PostgreSQL (`DATABASE_URL`) | idem | se connecter à la base si elle est joignable |

## 1. Révoquer (immédiatement)

1. **Déclarer** les deux valeurs compromises dans le registre des failles (F4) : elles ne doivent plus jamais
   être utilisées, nulle part.
2. **Générer de nouveaux secrets** avec un générateur cryptographique, hors du dépôt :
   `deploy/scripts/deploy.sh` crée `~/.config/meditrack/secrets.env` (mode 600) avec `openssl rand`.
3. **Remplacer les secrets en service** sur le cluster : `deploy/scripts/rotate-secrets.sh`
   - nouvelle clé JWT et nouveaux mots de passe générés ;
   - `ALTER ROLE ... PASSWORD` dans PostgreSQL ;
   - Secrets Kubernetes mis à jour, puis redémarrage de l'API.
   Effet : **tous les jetons signés avec l'ancienne clé sont refusés** (`401`), l'ancien mot de passe de la
   base ne fonctionne plus.
4. **Vérifier** : un jeton émis avant la rotation est refusé ; l'application fonctionne avec les nouveaux.

Dans notre cas, les valeurs fuitées n'avaient jamais été utilisées par un déploiement (le script de
déploiement a toujours généré ses propres secrets). La révocation consiste donc surtout à garantir qu'elles ne
le seront jamais : le code n'a plus de valeur par défaut et refuse de démarrer sans secret fourni (commit
`fix(security): F4`).

## 2. Purger (ensuite seulement)

```bash
# Fichier de remplacements HORS du dépôt, une ligne par valeur : <valeur>==>***REMOVED***
pip install git-filter-repo
git filter-repo --replace-text /chemin/hors/depot/remplacements.txt --force
shred -u /chemin/hors/depot/remplacements.txt
gitleaks git . --config .gitleaks.toml --redact      # attendu : no leaks found
git push --force-with-lease origin main               # si le dépôt distant avait déjà l'historique
```

Après une purge sur un dépôt déjà partagé : prévenir l'équipe (chacun re-clone), demander à GitHub la
suppression des vues en cache si le dépôt était public, et supprimer les artefacts de CI qui contiendraient
l'ancienne valeur.

## 3. Ce que nous avons fait

| Étape | Date | Preuve |
|-------|------|--------|
| Secrets déclarés compromis (registre F4) | 2026-12-16 | `docs/security/01-registre-des-failles.md` |
| Code sans valeur par défaut, démarrage refusé sans secret | 2026-12-16 | commit `fix(security): F4`, tests `test_f4_*` |
| Nouveaux secrets générés à l'exécution, jamais dans Git | 2026-12-16 | `deploy/scripts/deploy.sh` |
| Historique purgé avec `git filter-repo --replace-text` | 2026-12-16 | `docs/evidence/02-purge-historique-F4.txt` |
| Gitleaks sur tout l'historique : aucun secret | 2026-12-16 | job « Security · Secrets » |
| Rotation sur le cluster (`rotate-secrets.sh`), ancien jeton refusé | jour de la démo | à rejouer en direct, voir `docs/DEMO.md` |

## Limite

La purge réécrit tous les identifiants de commit à partir du commit initial. Le registre des failles cite les
commits par leur **message** (`fix(security): F1 …`), pas par leur identifiant, pour rester valable.
