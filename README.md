# MediTrack : projet DevSecOps

Projet du module DevSecOps (ING-5-SSIR, TEK-UP), thème **MediTrack** : rendez-vous et dossiers patients.
Une application avec une vraie surface d'attaque (données de santé, trois rôles, accès direct à des objets),
sécurisée sur tout son cycle de vie, du code source à la détection d'incidents en exécution.

- **Application :** API Python FastAPI qui sert aussi une interface web minimale, PostgreSQL 16.
- **Rôles :** patient (ses rendez-vous et dossiers), médecin (ses dossiers rédigés, recherche de patients),
  administrateur (comptes soignants, **sans** accès aux données de santé).
- **Point de départ volontairement vulnérable :** six failles F1 à F6, documentées et exploitées **avant**
  correction, puis corrigées et tracées.

**Pour tout installer et vérifier sur Ubuntu Desktop, étape par étape : [`docs/DEMO.md`](docs/DEMO.md).**

## Ce que le dépôt démontre

| Exigence (cahier des charges) | Où | Preuve |
|-------------------------------|----|--------|
| §4.1 Conteneur multi-étapes, base minimale, non-root, sans secret | `app/Dockerfile`, `app/.dockerignore` | job *Image* : scan Trivy (CVE + secrets), refus du root, démarrage en lecture seule sans capacité |
| §4.2 Au moins 4 failles, STRIDE, OWASP Top 10:2025, documentées **avant** correction | `docs/security/01`, `02` | `git log --reverse` : le registre précède chaque `fix(security)` ; `docs/evidence/01` |
| §4.3 Étape de sécurité **bloquante**, 5 contrôles, politique écrite | `.github/workflows/ci.yml`, `docs/security/03` | SAST, dépendances, secrets (tout l'historique, caviardé), IaC, image → `Security gate` |
| §4.4 Secrets à l'exécution, « révoquer d'abord, purger ensuite » | `deploy/scripts/deploy.sh`, `rotate-secrets.sh`, `docs/security/05` | `docs/evidence/02` : Gitleaks 2 fuites → purge → 0 |
| §4.5 Kubernetes durci : moindre privilège, refus réseau par défaut, admission | `deploy/k8s/` | `deploy/scripts/verify-hardening.sh` : 13 vérifications |
| §4.6 DAST authentifié **après** déploiement, ≥ 2 failles confirmées puis disparues | job *DAST*, `tests/dast/` | `docs/evidence/03` : F1, F2, F3 présentes → conformes |
| §4.7 Journaux structurés, détection, plan de réponse | `app/meditrack/observability.py`, `deploy/k8s/monitoring/`, `docs/security/06` | `tests/detection/replay-attacks.sh` (4 alertes), `incident-exercise.sh` |

## Architecture

```
            Kubernetes (minikube + Calico), Pod Security « restricted » + Kyverno, un namespace par tier
 ┌─────────────── meditrack-app ───────────────┐        ┌──────── meditrack-db ────────┐
 │ api : FastAPI non-root, lecture seule        │──5432─▶│ PostgreSQL 16                 │
 │ interface web + API, journal JSON,           │        │ rôle applicatif non superuser │
 │ X-Correlation-ID, événements security.*      │        │ aucune sortie réseau          │
 └──────────────────────────────────────────────┘        └───────────────────────────────┘
 ┌──────────────────────────── meditrack-monitoring ───────────────────────────────┐
 │ Alloy (lit les journaux par l'API K8s) ─▶ Loki (stockage + 4 règles) ─▶ Grafana │
 └──────────────────────────────────────────────────────────────────────────────────┘
 Chaque namespace : NetworkPolicy « tout refuser », puis seulement les flux nécessaires.
```

**Pipeline (GitHub Actions)** : tests (fonctionnels + régression de sécurité) → SAST (Semgrep + règles
maison) → dépendances (Trivy fs) → secrets sur tout l'historique (Gitleaks + règles maison) → IaC (Trivy config)
→ image (Trivy + non-root + lecture seule) → **DAST** dans un cluster kind jetable (tests de logique métier +
ZAP authentifié) → `Security gate`. `main` protégée : PR obligatoire, `Security gate` requis.

## Failles

| ID | Faille | OWASP 2025 | Détectée par | Corrigée par |
|----|--------|------------|--------------|--------------|
| F1 | Injection SQL (recherche de patients) | A05 | Semgrep, DAST | paramètres liés |
| F2 | Dossier médical d'autrui lisible (IDOR) | A01 | DAST (logique métier) | contrôle d'appartenance, 404 uniforme |
| F3 | Élévation de rôle à l'inscription | A01 | DAST (logique métier) | rôle non modifiable (`extra=forbid`) |
| F4 | Clé JWT et mot de passe BD en dur | A04 / A07 | Gitleaks | secrets à l'exécution, rotation, purge |
| F5 | `python-jose 3.3.0` vulnérable | A03 | Trivy fs | PyJWT, un seul algorithme |
| F6 | Root, debug, `/docs` publics, pas d'en-têtes | A02 | Trivy config + image, tests | image durcie, debug coupé, CSP |

Détail : [`docs/security/01-registre-des-failles.md`](docs/security/01-registre-des-failles.md).

## Développement local

```bash
cd app && pip install -r requirements-dev.txt && pytest
```

32 tests : parcours fonctionnels, un ou plusieurs tests de régression par faille (`test_f1_*` … `test_f6_*`),
et les journaux (correlation ID, aucune donnée sensible).

## Documentation

| Document | Contenu |
|----------|---------|
| [`docs/DEMO.md`](docs/DEMO.md) | installation Ubuntu, scénario de démonstration, dépannage |
| [`docs/RAPPORT.md`](docs/RAPPORT.md) | rapport de sécurité : failles, correctifs, cartographie, réflexion critique |
| [`docs/security/`](docs/security/) | registre des failles, modèle de menace, politique de blocage, exceptions, révocation, plan de réponse |
| [`docs/evidence/`](docs/evidence/) | preuves datées (exploitation, purge, DAST avant/après) |
| [`docs/CONTRIBUTIONS.md`](docs/CONTRIBUTIONS.md) | fiches de contribution individuelles (Annexe B) |

## Usage d'outils d'IA (cahier §6)

Un assistant d'IA (Claude, Anthropic) a été utilisé pour produire une première version du code de
l'application, des manifestes Kubernetes, du pipeline, des scripts de test et de la documentation, à partir
d'un projet de référence du même module. L'équipe a ensuite relu, exécuté et validé chaque élément : tests
unitaires, scans (Semgrep, Gitleaks, Trivy, pip-audit), tests dynamiques avant/après, déploiement sur
minikube. Ce qui a été vérifié, et par qui, est indiqué dans `docs/CONTRIBUTIONS.md`.

## Cadre légal

Tous les tests offensifs visent **uniquement** notre propre instance, en local ou dans le cluster jetable de
la CI (Code pénal tunisien, art. 199 bis et suivants ; Convention de Budapest).
