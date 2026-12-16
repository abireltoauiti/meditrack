# Plan de réponse à incident

Cadre : les cinq phases du cahier (§4.7) — **détecter, contenir, éradiquer, rétablir, apprendre** — plus deux
étapes qui conditionnent la qualité de la réponse : **trier** (gravité) et **préserver les preuves** avant d'agir.

## 1. Rôles (équipe de 3 ou 4)

| Rôle | Responsabilité |
|------|----------------|
| Responsable d'incident | décide, tient la fiche d'incident (heure, action, résultat) |
| Analyste | interroge Loki/Grafana, établit les faits et la gravité |
| Opérateur | agit sur le cluster et les comptes (suspension, rotation, redéploiement) |
| Communication | informe l'encadrant ; en production : le DPO, et l'INPDP si des données de santé ont fuité |

## 2. Gravité

| Niveau | Critère | Délai de confinement visé |
|--------|---------|---------------------------|
| SEV-1 | données de santé ou empreintes de mots de passe **effectivement lues** par un tiers ; clé JWT compromise | immédiat (< 15 min) |
| SEV-2 | compte privilégié (médecin, admin) utilisé de façon anormale, sans fuite prouvée | < 1 h |
| SEV-3 | tentative **bloquée** par les contrôles (404, 403, 401), aucune donnée sortie | dans la journée |

## 3. Phases communes

1. **Détecter** : une alerte Loki passe à *firing* (Grafana → Alerting → Alert rules), ou un signalement.
2. **Trier** : dans Grafana, tableau « MediTrack · Sécurité ». Qui (`user_id`, `account_ref`), quoi (`event`,
   `route`), depuis quand, et surtout : **l'attaque a-t-elle réussi** (réponses `200` sur des ressources d'autrui) ?
3. **Préserver** avant d'agir : exporter les journaux concernés (requête Loki), la liste des pods et les
   empreintes d'images, calculer un `SHA256SUMS`. Ne jamais copier de mot de passe ou de jeton dans la fiche.
4. **Contenir** : suspendre le compte (`POST /api/admin/users/{id}/disable` : effet immédiat, les jetons déjà
   émis sont refusés), ou faire tourner les secrets (`deploy/scripts/rotate-secrets.sh`).
5. **Éradiquer** : corriger la cause (code, configuration, dépendance), avec un test de régression, par une PR
   qui passe la `Security gate`.
6. **Rétablir** : redéployer la version corrigée, vérifier (`verify-hardening.sh`, tests DAST), réactiver les
   comptes légitimes.
7. **Apprendre** : retour d'expérience sous 48 h, sans recherche de coupable : ce qui a marché, ce qui a manqué,
   quelles règles ou quels contrôles ajouter.

## 4. Scénarios (un par règle de détection)

### Scénario A — tentative d'injection (`MeditrackInjectionAttempt`)

- **Signal :** `security.injection_attempt` (paramètre et type de motif ; jamais la valeur).
- **Trier :** suivre le `correlation_id` : quel compte, quelle route, quels statuts ? Des réponses `200` avec un
  volume anormal sur `/api/patients/search` → suspecter une injection réussie (SEV-1). Statuts `401/403/422` ou
  résultats vides → tentative (SEV-3).
- **Contenir :** suspendre le compte s'il est authentifié ; sinon, en production, bloquer l'adresse source à
  l'Ingress ou au WAF.
- **Éradiquer :** vérifier que la route utilise des paramètres liés (F1) et que Semgrep a une règle pour ce motif.
- **Si SEV-1 :** considérer les empreintes de mots de passe comme compromises : réinitialisation forcée,
  rotation de la clé JWT.

### Scénario B — énumération de dossiers médicaux (`MeditrackRecordEnumeration`)

- **Signal :** ≥ 5 `security.access_denied` pour un même `user_id` en 5 minutes.
- **Trier :** ce même utilisateur a-t-il obtenu des `200` sur `/api/records/{record_id}` pour des dossiers qui ne
  sont pas les siens ? Non → SEV-3. Oui → SEV-1 (fuite de données de santé).
- **Contenir :** suspendre le compte.
- **Éradiquer :** vérifier le contrôle d'appartenance (F2) et son test de régression.
- **SEV-1 :** lister les dossiers lus, prévenir les patients concernés et l'autorité (INPDP en Tunisie).
- **Exercice déroulé :** `tests/detection/incident-exercise.sh` (fiche produite automatiquement).

### Scénario C — force brute sur un compte (`MeditrackLoginBruteForce`)

- **Signal :** ≥ 10 `security.auth_failed` pour un même `account_ref` en 5 minutes.
- **Trier :** `known_account=true` (compte réel visé) ou `false` (adresse inventée) ? Un succès de connexion
  juste après la série → SEV-2.
- **Contenir :** suspendre le compte visé le temps de joindre son titulaire ; en production, limitation de débit
  par adresse source.
- **À ajouter :** une règle « une même source sur beaucoup de comptes » (bourrage d'identifiants).

### Scénario D — essai de fonctions d'un autre rôle (`MeditrackRoleProbing`)

- **Signal :** ≥ 5 `security.role_denied` pour un même `user_id` en 5 minutes (ex. un patient qui appelle
  `/api/admin/users`).
- **Trier :** recherche d'une élévation de privilège (type F3). Vérifier qu'aucun appel du même compte n'a
  réussi sur une route d'un autre rôle.
- **Contenir :** suspendre le compte ; vérifier qu'aucun compte admin récent n'a été créé (`GET /api/admin/users`).

### Scénario E — secret exposé (Gitleaks rouge, fuite signalée)

- Appliquer [05-procedure-revocation-purge.md](05-procedure-revocation-purge.md) : **révoquer d'abord**
  (`rotate-secrets.sh`), **purger ensuite**.

## 5. Limites connues

- Aucune notification ne part : l'alerte est visible dans Grafana seulement (pas d'Alertmanager). Le délai de
  détection dépend donc d'une personne qui regarde.
- Les journaux sont conservés 7 jours dans Loki, sur le même cluster : un attaquant qui contrôle le cluster
  peut les effacer. En production : export vers un stockage externe en écriture seule.
- Les seuils sont réglés pour la démonstration (bas), pas sur du trafic réel.
