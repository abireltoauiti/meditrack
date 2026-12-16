# Tests dynamiques avant / après correction (cahier §4.6)

Exécutés le 2026-12-16 avec les scripts du dépôt (`tests/dast/seed.sh` puis `tests/dast/business-logic.sh`)
contre l'application **en marche** (uvicorn + SQLite, environnement de développement), comptes et mots de passe aléatoires.
Dans la CI, les mêmes scripts tournent contre le déploiement Kubernetes jetable (job « Security · DAST »),
suivis du scan ZAP authentifié.

## Version vulnérable (commit `ci: étape de sécurité bloquante…`)

Cible : http://127.0.0.1:18081 (instance de test jetable). **3 réussis, 4 en échec.**

| Faille | Test | Attendu | Obtenu | Statut |
|---|---|---|---|---|
| F2 | patient B lit le dossier du patient A | 404 | **200** | **PRÉSENTE** |
| F2 | l'administrateur lit un dossier médical | 404 | **200** | **PRÉSENTE** |
| F2 | la patiente A lit son propre dossier (témoin) | 200 | 200 | conforme |
| F3 | inscription publique avec role=admin | pas admin | **admin** | **PRÉSENTE** |
| F1 | UNION SELECT ... password_hash FROM users | aucune fuite | **empreintes divulguées** | **PRÉSENTE** |
| — | liste des dossiers sans jeton | 401 | 401 | conforme |
| — | recherche de patients par un patient | 403 | 403 | conforme |

## Version corrigée (HEAD)

Cible : http://127.0.0.1:18082 (instance de test jetable). **7 réussis, 0 en échec.**

| Faille | Test | Attendu | Obtenu | Statut |
|---|---|---|---|---|
| F2 | patient B lit le dossier du patient A | 404 | 404 | conforme |
| F2 | l'administrateur lit un dossier médical | 404 | 404 | conforme |
| F2 | la patiente A lit son propre dossier (témoin) | 200 | 200 | conforme |
| F3 | inscription publique avec role=admin | pas admin | pas admin | conforme |
| F1 | UNION SELECT ... password_hash FROM users | aucune fuite | aucune fuite | conforme |
| — | liste des dossiers sans jeton | 401 | 401 | conforme |
| — | recherche de patients par un patient | 403 | 403 | conforme |

F1, F2 et F3 sont **confirmées dynamiquement**, puis **disparaissent** après correction.

## Rejeu des attaques de détection sur la version corrigée (journaux de l'API)

| Événement | Lignes | Seuil de la règle | Règle |
|---|---|---|---|
| security.injection_attempt | 3 | > 0 en 5 min | MeditrackInjectionAttempt |
| security.access_denied | 6 (même utilisateur) | ≥ 5 en 5 min | MeditrackRecordEnumeration |
| security.auth_failed | 12 (même compte) | ≥ 10 en 5 min | MeditrackLoginBruteForce |
| security.role_denied | 6 (même utilisateur) | ≥ 5 en 5 min | MeditrackRoleProbing |

Recherchés dans les journaux et **absents** : `UNION SELECT`, `<script>`, `OR '1'='1`, l'adresse e-mail visée, le texte des diagnostics.

La chaîne complète (Alloy → Loki → alerte *firing*) se vérifie sur le cluster avec `tests/detection/replay-attacks.sh`.
