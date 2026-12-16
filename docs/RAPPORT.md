# Rapport de sécurité : MediTrack

Projet DevSecOps, ING-5-SSIR, TEK-UP, 2026/27. Équipe : Abir Touaiti, Douaa Ben Mbarek.

> Tous les résultats ci-dessous sont ceux réellement obtenus le 16/12/2026 : pipeline GitHub Actions (exécutions
> n° 4 et 5, vertes) et cluster minikube de l'équipe. Les sorties brutes sont dans `docs/evidence/`.

## 1. Objet

MediTrack gère les rendez-vous et les dossiers médicaux d'un cabinet : trois rôles (patient, médecin,
administrateur), une base PostgreSQL, et des **données de santé**, la catégorie la plus sensible des données
personnelles. Le projet part d'une version volontairement vulnérable (six failles), puis applique une démarche
de sécurité automatisée sur tout le cycle de vie : code, build, livraison, exécution, exploitation.

## 2. Architecture

- **API** FastAPI (Python 3.13) qui sert aussi l'interface web, image Alpine multi-étapes, utilisateur 10001.
- **PostgreSQL 16**, rôle applicatif propriétaire de sa seule base, sans droit de superutilisateur.
- **Kubernetes** (minikube, Calico) : namespaces `meditrack-app`, `meditrack-db`, `meditrack-monitoring`.
- **Supervision** : Alloy → Loki (4 règles de détection) → Grafana.
- **CI** GitHub Actions : 5 contrôles statiques + DAST sur cluster kind jetable, réunis par la `Security gate`.

## 3. Modèle de menace (résumé)

Méthode STRIDE, détail dans `docs/security/02-modele-de-menace.md`. Trois frontières de confiance :
navigateur → API, API → base, code → production. Les menaces les plus graves pour ce contexte :

1. **Divulgation** de dossiers médicaux (IDOR, injection) ;
2. **Usurpation** par une clé JWT connue ;
3. **Élévation de privilège** (rôle choisi par l'utilisateur, conteneur root).

L'administrateur n'a volontairement **pas** accès aux données de santé : il gère des comptes, pas des soins.

## 4. Failles, correctifs et cartographie OWASP Top 10:2025

| ID | Faille | OWASP | CWE | Cause | Correctif | Vérification |
|----|--------|-------|-----|-------|-----------|--------------|
| F1 | Injection SQL, recherche de patients | A05 Injection | 89 | f-string passée à `text()` | expressions SQLAlchemy, paramètres liés, jokers échappés | `test_f1_*`, Semgrep, DAST |
| F2 | IDOR sur `/api/records/{id}` | A01 Broken Access Control | 639 | authentification sans contrôle d'appartenance | règle par rôle, 404 uniforme, refus journalisé | `test_f2_*`, DAST |
| F3 | `role` accepté à l'inscription | A01 Broken Access Control | 915, 269 | affectation de masse | `extra="forbid"`, rôle fixé côté serveur | `test_f3_*`, DAST |
| F4 | Clé JWT et mot de passe BD en dur | A04 Cryptographic Failures, A07 Authentication Failures | 321, 798 | valeurs par défaut committées | secrets à l'exécution, démarrage refusé sans secret, rotation, purge | Gitleaks (historique), `test_f4_*` |
| F5 | `python-jose 3.3.0` | A03 Software Supply Chain Failures | 1395 | bibliothèque non maintenue | PyJWT épinglé, un seul algorithme, `exp`/`sub` exigés | Trivy fs, `test_f5_*` |
| F6 | Root, debug, `/docs` publics, pas d'en-têtes | A02 Security Misconfiguration | 250, 209, 489 | configuration de développement | multi-étapes Alpine, non-root, debug coupé, CSP, erreurs génériques | Trivy config + image, `test_f6_*` |

Catégories du Top 10:2025 **non couvertes** par une faille volontaire : A06 (Insecure Design), A08 (Software or
Data Integrity Failures), A09 (Logging & Alerting Failures, traité par la partie observabilité), A10
(Mishandling of Exceptional Conditions, partiellement : F6 révélait les exceptions).

Chaque faille a été **exploitée avant correction** (`docs/evidence/01-exploitation-avant-correctifs.txt`) :
la charge `UNION SELECT` a renvoyé l'empreinte bcrypt des quatre comptes ; Bob a lu le diagnostic d'Alice ;
un visiteur s'est inscrit administrateur ; une apostrophe a renvoyé la trace Python avec la requête SQL.

## 5. Pipeline et politique de blocage

| Contrôle | Outil | Seuil bloquant | Sur la base vulnérable | Après correction |
|----------|-------|----------------|------------------------|------------------|
| SAST | Semgrep (`p/python`, `p/fastapi`, règle maison CWE-89) | ERROR | 1 résultat (F1) | 0 |
| Dépendances | Trivy fs | HIGH/CRITICAL corrigeable | python-jose (F5) | 0 (pip-audit : aucune vulnérabilité connue) |
| Secrets | Gitleaks, tout l'historique, `--redact` | 1 secret | 2 (F4) | 0 après purge |
| IaC | Trivy config | HIGH/CRITICAL | DS-0002 root (F6) | 0 (+ EXC-003 faux positif documenté) |
| Image | Trivy image + non-root + lecture seule | CVE HIGH/CRITICAL corrigeable, secret, root | root (F6) | 0 CVE HIGH/CRITICAL corrigeable, aucun secret, utilisateur 10001, démarre en lecture seule sans capacité |
| DAST | logique métier + ZAP | test en échec, alerte High | F1, F2, F3 présentes | 7/7 conformes ; ZAP authentifié : 0 alerte High |

Justification des seuils : `docs/security/03-politique-de-blocage.md`. Exceptions : registre `04`, chacune
limitée à un chemin et datée (EXC-001 jeton d'Alloy, EXC-002 image de base par étiquette, EXC-003 faux positif).

## 6. Gestion des secrets

Aucun secret dans le code ni dans l'image : `deploy.sh` les génère avec `openssl rand` dans
`~/.config/meditrack/secrets.env` (mode 600, hors dépôt) puis crée les Secrets Kubernetes. L'application
**refuse de démarrer** sans clé JWT d'au moins 32 caractères.

Procédure appliquée à F4 : **révoquer d'abord** (valeurs déclarées compromises, code sans valeur par défaut,
`rotate-secrets.sh` qui change la clé JWT et le mot de passe du rôle PostgreSQL), **purger ensuite**
(`git filter-repo --replace-text`). Gitleaks : 2 fuites avant, 0 après (`docs/evidence/02`).

## 7. Déploiement durci

- **Moindre privilège :** non-root (UID 10001 / 70), `allowPrivilegeEscalation: false`, `drop: [ALL]`,
  système de fichiers en lecture seule, seccomp `RuntimeDefault`, aucun jeton de compte de service, limites
  CPU/mémoire, rôle PostgreSQL non superutilisateur.
- **Réseau :** refus par défaut (entrée et sortie) dans chaque namespace, puis seulement `api → postgres:5432`
  et le DNS. Ni l'API ni la base ne peuvent joindre Internet.
- **Admission :** Pod Security « restricted » + Kyverno (7 règles CEL, `failurePolicy: Fail`). Vérifié hors
  cluster avec la CLI Kyverno : les 4 déploiements durcis passent, un Deployment non durci est refusé (R1).
- **Résultat de `verify-hardening.sh` sur minikube : 13 réussis, 0 échec** (`docs/evidence/04-verify-hardening.txt`) :
  pod root et privilégié refusé par Pod Security ; pod `:latest` sans limites refusé par Kyverno (R4) ;
  Deployment non durci refusé (R1) ; pod durci accepté ; API → base autorisée ; API → Internet, base → API et
  base → Internet bloqués ; application joignable (`/` 200, `/health` 200, `/api/records` sans jeton 401, `/docs` 404).

## 8. Tests dynamiques

Les scripts `tests/dast/` attaquent l'instance vivante avec de vrais comptes (aléatoires) : la version
vulnérable échoue sur 4 tests (F1, F2 ×2, F3), la version corrigée les passe tous (`docs/evidence/03`). Dans la
CI, ils tournent après le déploiement dans un cluster kind jetable, suivis d'un scan ZAP authentifié (jeton
médecin, spécification OpenAPI exposée seulement dans cet environnement).

## 9. Observabilité et réponse à incident

Journaux JSON avec `correlation_id`, route *modèle*, statut, durée, `user_id`, et des événements
`security.*`. Jamais : mot de passe, jeton, adresse e-mail (remplacée par une empreinte de 12 caractères),
contenu médical, chaîne de requête. Une tentative d'injection est journalisée par **nom de paramètre et type
de motif**, pas par sa valeur.

Quatre règles Loki (injection, énumération de dossiers, force brute, essai de rôle), chacune reliée à un
scénario du plan de réponse (`docs/security/06`). Le rejeu local a produit exactement les événements attendus
(3 / 6 / 12 / 6) et aucune valeur sensible. Sur le cluster (`docs/evidence/05`) : 3 injections, 7 accès refusés, 12 échecs de
connexion, 6 refus de rôle, tous journalisés avec leur correlation ID ; aucune des 6 valeurs sensibles recherchées
dans les journaux ; **les 4 alertes passent à *firing*** à la première évaluation. L'exercice d'incident
(`docs/evidence/06`) a classé l'attaque SEV-3 (aucun dossier lu), préservé 26 lignes de journaux avec leur
empreinte SHA-256, puis suspendu le compte : son jeton déjà émis a été refusé (401) immédiatement. Le confinement est immédiat : l'API relit le compte à chaque requête, un jeton déjà
émis est refusé dès la suspension.

## 10. Réflexion critique : ce que nos contrôles ne prouvent pas

- **Un pipeline vert n'est pas une preuve de sécurité.** Semgrep ne voit que les motifs connus : il n'a vu ni
  F2 ni F3, purement logiques. Seuls des tests qui connaissent les rôles les ont trouvés.
- **Les scanners de dépendances ne connaissent que les CVE publiées.** Une bibliothèque abandonnée sans CVE
  passerait ; python-jose a été vulnérable des années avant ses CVE.
- **ZAP n'explore que ce qu'on lui montre :** une spécification OpenAPI et un seul compte. Une route absente de
  la spécification, ou un défaut qui n'apparaît qu'entre deux comptes, lui échappe.
- **Nos tests de régression prouvent qu'une faille *précise* ne revient pas,** pas qu'il n'en existe pas d'autre.
- **Les chiffres sont des ordres de grandeur :** « 0 vulnérabilité » signifie « 0 vulnérabilité connue de ces
  bases, au-dessus de ce seuil, ce jour-là ». Une nouvelle CVE peut rendre le pipeline rouge sans changement de
  code : c'est pourquoi il tourne aussi chaque semaine.
- **Les seuils de détection sont réglés pour la démonstration** et produiraient des faux positifs en production
  (un patient qui se trompe d'identifiant cinq fois déclenche l'alerte d'énumération).
- **La purge de l'historique ne protège que notre copie :** seule la révocation rend les anciennes valeurs inoffensives.
- **Le contrôle d'admission protège le cluster de nos erreurs, pas d'un administrateur du cluster** : qui a les
  droits sur Kyverno peut désactiver la politique.

## 11. Limites et suites

TLS (Ingress) absent en laboratoire ; Secrets Kubernetes seulement encodés en base64 (chiffrement d'etcd ou
Vault à prévoir) ; pas de MFA pour les soignants ; pas de notification d'alerte (Alertmanager) ; image de base
non épinglée par digest (EXC-002) ; pas de signature d'image ni de vérification à l'admission.

## 12. Usage d'outils d'IA

Un assistant d'IA (Claude, Anthropic) a produit une première version du code, des manifestes, du pipeline,
des scripts et de la documentation. L'équipe a relu et exécuté chaque élément ; les vérifications faites par
chacun sont dans `docs/CONTRIBUTIONS.md`.
