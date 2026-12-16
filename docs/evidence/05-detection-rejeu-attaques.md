# Rejeu d'attaques et détection (2026-12-16T22:20:18Z)

Cible : déploiement de test de l'équipe (minikube). Run `151e4443`.

Alertes actives **avant** le rejeu : aucune.

## A. Tentative d'injection

| Requête | Statut | Correlation ID |
|---|---|---|
| A1 (motif 1) | 200 | `9cca8335-ccd4-497c-b003-a38ecb34e417` |
| A2 (motif 2) | 200 | `4664cb6d-a341-4a46-bbed-df0efc312dc1` |
| A3 (motif 3) | 200 | `5fc8d7f8-d5fb-449a-8bb5-7f7e58a3d7db` |

## B. Énumération de dossiers médicaux

Bob demande le dossier d'Alice puis 6 identifiants voisins. Statuts : `404 404 404 404 404 404 404`.
Correlation ID de la première requête : `cfd45d68-9e74-4bd4-a7fe-e6ae13d8c64d`.

## C. Force brute sur un compte

12 connexions avec un mauvais mot de passe. Statuts :` 401 401 401 401 401 401 401 401 401 401 401 401`.

## D. Essai de fonctions d'un autre rôle

6 appels à `/api/admin/users` avec un jeton patient. Statuts :` 403 403 403 403 403 403`.

## Vérifications

| Résultat | Vérification |
|---|---|
| PASS | B : chaque dossier d'autrui répond 404, le correctif F2 tient (obtenu :404 404 404 404 404 404 404) |
| PASS | D : chaque appel admin d'un patient répond 403 (obtenu : 403 403 403 403 403 403) |
| PASS | A2 : le correlation ID `4664cb6d-a341-4a46-bbed-df0efc312dc1` relie la requête et l'événement de sécurité (2 lignes) |
| PASS | A : 3 événements injection_attempt (attendu ≥ 3) |
| PASS | B : l'événement access_denied porte le correlation ID de la requête de Bob |
| PASS | C : 12 événements auth_failed (attendu ≥ 12) |
| PASS | D : 6 événements role_denied (attendu ≥ 6) |
| PASS | Aucune charge, adresse e-mail, jeton ni donnée médicale dans les journaux (6 valeurs cherchées) |
| PASS | Alerte MeditrackInjectionAttempt : firing depuis 2026-12-16T22:20:20.304783126Z (gravité high, valeur 3e+00) |
| PASS | Alerte MeditrackRecordEnumeration : firing depuis 2026-12-16T22:20:20.304783126Z (gravité high, valeur 7e+00) |
| PASS | Alerte MeditrackLoginBruteForce : firing depuis 2026-12-16T22:20:20.304783126Z (gravité medium, valeur 1.2e+01) |
| PASS | Alerte MeditrackRoleProbing : firing depuis 2026-12-16T22:20:20.304783126Z (gravité medium, valeur 6e+00) |

## Suite

Une alerte *firing* déclenche le plan de réponse : `docs/security/06-plan-reponse-incident.md`
(un scénario par règle). Exercice déroulé : `tests/detection/incident-exercise.sh`.
