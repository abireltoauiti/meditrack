# Registre des failles

Ce registre est écrit **avant** toute correction (cahier des charges §4.2). L'historique Git le prouve : ce
fichier est ajouté dans un commit `docs(security)` qui précède chaque commit `fix(security)`.

La base de départ est volontairement imparfaite : six failles distinctes, toutes exploitables sur notre propre
instance. Les preuves d'exploitation sont dans [`docs/evidence/01-exploitation-avant-correctifs.txt`](../evidence/01-exploitation-avant-correctifs.txt).

| ID | Faille | OWASP Top 10:2025 | CWE | Gravité | Contrôle qui la détecte |
|----|--------|-------------------|-----|---------|--------------------------|
| F1 | Injection SQL dans la recherche de patients | A05 Injection | CWE-89 | Critique | SAST (Semgrep), DAST |
| F2 | Accès direct au dossier médical d'un autre patient (IDOR) | A01 Broken Access Control | CWE-639 | Élevée | DAST (tests de logique métier) |
| F3 | Élévation de rôle à l'inscription (champ `role` accepté) | A01 Broken Access Control | CWE-915, CWE-269 | Critique | DAST (tests de logique métier) |
| F4 | Secrets écrits en dur dans le code (clé JWT, mot de passe PostgreSQL) | A04 Cryptographic Failures / A07 Authentication Failures | CWE-321, CWE-798 | Critique | Secrets (Gitleaks), image (Trivy secret) |
| F5 | Dépendance vulnérable `python-jose 3.3.0` | A03 Software Supply Chain Failures | CWE-1395 | Élevée à critique | Dépendances (Trivy fs) |
| F6 | Mauvaise configuration : conteneur root, mode debug, documentation interactive exposée | A02 Security Misconfiguration | CWE-250, CWE-209, CWE-489 | Élevée | Image (Trivy + contrôle root), IaC, DAST |

---

## F1 — Injection SQL dans la recherche de patients

- **Emplacement :** `app/meditrack/routes/patients.py`, fonction `search`, `GET /api/patients/search?q=`.
- **Cause :** le terme recherché est inséré dans la requête par une f-string, puis exécuté par `text(sql)`.
  La valeur de l'utilisateur devient du code SQL.
- **Exploitation :** un médecin (ou quiconque a obtenu un jeton médecin ou admin) envoie
  `zzz') UNION SELECT id, email, password_hash FROM users --`. La réponse contient l'adresse e-mail et
  l'empreinte bcrypt de **tous** les comptes, administrateur compris.
- **Impact :** confidentialité de toute la base (dossiers médicaux compris, par une autre requête UNION),
  attaque hors ligne des empreintes, élévation de privilège.
- **Correctif prévu :** paramètres liés (`:q`), échappement des jokers `%` et `_`, longueur bornée.

## F2 — Accès direct au dossier médical d'un autre patient (IDOR)

- **Emplacement :** `app/meditrack/routes/records.py`, fonction `get_record`, `GET /api/records/{id}`.
- **Cause :** la route vérifie que l'appelant est connecté, mais pas que le dossier lui appartient.
  Les identifiants sont séquentiels : il suffit de les incrémenter.
- **Exploitation :** Bob (patient) demande `GET /api/records/1` et reçoit le diagnostic d'Alice.
- **Impact :** fuite de données de santé, catégorie particulière au sens du RGPD et de la loi tunisienne
  n° 2004-63 sur la protection des données personnelles.
- **Correctif prévu :** contrôle d'appartenance côté serveur. Patient : ses dossiers. Médecin : les dossiers
  qu'il a rédigés. Administrateur : aucun (il gère des comptes, pas des soins). Réponse `404` identique que le
  dossier existe ou non, pour ne rien révéler. Chaque refus est journalisé (`security.access_denied`).

## F3 — Élévation de rôle à l'inscription

- **Emplacement :** `app/meditrack/routes/auth.py`, modèle `RegisterIn` et fonction `register`.
- **Cause :** le modèle d'inscription publique expose un champ `role`, recopié tel quel en base
  (affectation de masse).
- **Exploitation :** `POST /api/auth/register` avec `"role": "admin"` crée un administrateur, qui liste ensuite
  tous les comptes avec `GET /api/admin/users`.
- **Impact :** prise de contrôle complète de l'application par n'importe quel visiteur.
- **Correctif prévu :** le rôle n'est plus un champ d'entrée (`extra="forbid"`) ; l'inscription publique crée
  toujours un patient ; seuls les administrateurs créent des comptes soignants.

## F4 — Secrets écrits en dur

- **Emplacement :** `app/meditrack/config.py` (valeurs par défaut de `JWT_SECRET` et `DATABASE_URL`).
- **Cause :** valeurs « pratiques » pour le développement, committées dans le dépôt, donc présentes dans
  l'historique et dans l'image (`COPY . .`).
- **Exploitation :** quiconque lit le dépôt ou l'image peut **signer ses propres jetons** avec la clé JWT
  (n'importe quel `sub`, n'importe quel rôle) et se connecter à la base si elle est joignable.
- **Impact :** contournement total de l'authentification.
- **Correctif prévu :** secrets fournis uniquement à l'exécution (Secret Kubernetes) ; l'application refuse de
  démarrer sans clé JWT d'au moins 32 caractères ; procédure « révoquer d'abord, purger ensuite »
  (`docs/security/05-procedure-revocation-purge.md`).

## F5 — Dépendance vulnérable `python-jose 3.3.0`

- **Emplacement :** `app/requirements.txt`.
- **Cause :** bibliothèque JWT non maintenue pendant plusieurs années, épinglée sur une version vulnérable.
- **Vulnérabilités :** CVE-2024-33663 (confusion d'algorithme avec les clés ECDSA), CVE-2024-33664 (déni de
  service par JWE compressé), corrigées en 3.4.0. Elle tire aussi `ecdsa`, sans correctif disponible pour
  l'attaque Minerva.
- **Exploitation :** détectée par l'analyse des dépendances (`pip-audit` : 8 avis sur 2 paquets, voir
  la preuve). Notre usage (HS256 seulement) réduit l'exposition réelle, mais une dépendance critique
  connue ne doit pas partir en production : c'est exactement ce que le contrôle doit bloquer.
- **Correctif prévu :** remplacement par `PyJWT`, maintenu, en version épinglée ; liste blanche d'algorithmes.

## F6 — Mauvaise configuration

- **Emplacement :** `app/Dockerfile`, `app/meditrack/config.py` (`DEBUG = True`), `app/meditrack/main.py`.
- **Causes :**
  - image à une seule étape sur `python:3.13` complète (des centaines de paquets inutiles), exécutée en **root** ;
  - `COPY . .` : tout le dossier part dans l'image, tests et caches compris ;
  - mode debug : une erreur renvoie la trace Python complète, **requête SQL comprise** ;
  - `/docs` et `/openapi.json` publics : la carte de toutes les routes est offerte ;
  - aucun en-tête de sécurité (CSP, `X-Frame-Options`, `nosniff`).
- **Exploitation :** une simple apostrophe dans la recherche (`q='`) renvoie une erreur 500 avec la trace et
  le SQL, ce qui guide l'exploitation de F1.
- **Impact :** fuite d'informations internes ; une évasion du processus donnerait root dans le conteneur.
- **Correctif prévu :** image multi-étapes sur base minimale, utilisateur non-root numérique, `.dockerignore`,
  debug désactivé, documentation interactive désactivée hors environnement de test, gestionnaire d'erreurs
  générique, en-têtes de sécurité.

---

## Suivi

Commits cités par leur message (la purge de F4 a réécrit les identifiants).

| ID | Documentée | Exploitée | Corrigée (commit) | Test de régression | Confirmée en dynamique |
|----|-----------|-----------|-------------------|--------------------|------------------------|
| F1 | oui | oui | `fix(security): F1 injection SQL…` | `test_f1_*`, Semgrep | oui → disparue (`docs/evidence/03`) |
| F2 | oui | oui | `fix(security): F2 accès direct…` | `test_f2_*` | oui → disparue (`docs/evidence/03`) |
| F3 | oui | oui | `fix(security): F3 élévation de rôle…` | `test_f3_*` | oui → disparue (`docs/evidence/03`) |
| F4 | oui | oui (Gitleaks) | `fix(security): F4 secrets…` + purge | `test_f4_*`, Gitleaks sur l'historique | — |
| F5 | oui | oui (scanner) | `fix(security): F5 dépendance…` | `test_f5_*`, Trivy fs | — |
| F6 | oui | oui | `fix(security): F6 conteneur durci…` | `test_f6_*`, job Image, Trivy config | `/docs` 404, en-têtes présents |
