# Modèle de menace (STRIDE)

## 1. Ce que l'on protège

| Actif | Pourquoi il compte |
|-------|--------------------|
| Dossiers médicaux (diagnostics, notes) | données de santé : la fuite la plus grave possible ici |
| Comptes et empreintes de mots de passe | réutilisation des mots de passe, usurpation |
| Clé de signature JWT | qui la détient fabrique n'importe quelle identité, y compris admin |
| Mots de passe PostgreSQL | accès direct à toutes les données, sans passer par l'application |
| Rendez-vous | intégrité du planning, vie privée (qui consulte quel médecin) |
| Disponibilité du service | un cabinet sans planning ne travaille pas |

## 2. Acteurs

- **Visiteur anonyme** : peut s'inscrire comme patient.
- **Patient** : ses rendez-vous et ses dossiers.
- **Médecin** : ses rendez-vous, les dossiers qu'il rédige, la recherche de patients.
- **Administrateur** : création des comptes soignants. Il n'a **pas** accès aux données de santé (moindre privilège).
- **Attaquant** : visiteur, patient curieux ou compte soignant compromis.

## 3. Flux de données et frontières de confiance

```
 Navigateur ──HTTPS(*)──▶ [F1] API MediTrack (FastAPI, pod non-root) ──TCP 5432──▶ PostgreSQL
   (non fiable)          frontière 1                                  frontière 2   (aucune sortie réseau)
                              │ journaux JSON (stdout)
                              ▼
                        Alloy ──▶ Loki (règles de détection) ──▶ Grafana
 CI GitHub Actions ──▶ image ──▶ cluster (minikube)        frontière 3 : chaîne d'approvisionnement
 (*) en laboratoire : port-forward ; en production : Ingress avec TLS.
```

- **Frontière 1** (Internet → API) : tout ce qui entre est non fiable (corps, paramètres, en-têtes, jeton).
- **Frontière 2** (API → base) : seule l'API parle à PostgreSQL, avec un rôle qui n'est pas superutilisateur.
- **Frontière 3** (code → production) : dépendances, image de base, pipeline.

## 4. Menaces par catégorie STRIDE

| STRIDE | Menace | Élément | Faille liée | Contre-mesure |
|--------|--------|---------|-------------|---------------|
| **S**poofing | Fabriquer un jeton admin avec la clé JWT lue dans le dépôt | API / auth | F4 | secret à l'exécution, rotation, Gitleaks bloquant |
| **S**poofing | Force brute sur un compte | `/api/auth/login` | — | bcrypt (coût 12), alerte `MeditrackLoginBruteForce` |
| **T**ampering | Modifier une requête SQL par la recherche | `/api/patients/search` | F1 | paramètres liés, Semgrep bloquant |
| **T**ampering | Image ou dépendance altérée | chaîne CI | F5 | Trivy fs + image, versions épinglées |
| **R**epudiation | Un accès illégitime sans trace | API | — | journaux structurés, identifiant de corrélation, identifiant utilisateur |
| **I**nformation disclosure | Lire le dossier d'un autre patient | `/api/records/{id}` | F2 | contrôle d'appartenance, 404 uniforme, alerte d'énumération |
| **I**nformation disclosure | Trace et SQL dans les erreurs | API | F6 | debug désactivé, erreurs génériques |
| **I**nformation disclosure | Données sensibles dans les journaux | journaux | — | ni mot de passe, ni jeton, ni e-mail en clair, ni diagnostic |
| **D**enial of service | Épuiser le nœud | pods | — | limites CPU/mémoire, entrées bornées |
| **E**levation of privilege | S'inscrire avec `role=admin` | `/api/auth/register` | F3 | rôle non modifiable par l'utilisateur |
| **E**levation of privilege | Sortir du conteneur en root | pod | F6 | non-root, `drop ALL`, FS en lecture seule, seccomp, Kyverno |
| **E**levation of privilege | Pod compromis qui atteint la base ou Internet | réseau | — | NetworkPolicies en refus par défaut |

## 5. Hors périmètre (assumé)

- TLS de bout en bout et Ingress (laboratoire mono-nœud, accès par `port-forward`).
- Chiffrement d'etcd au repos et coffre externe (Vault) : les Secrets Kubernetes sont seulement encodés en base64.
- Authentification forte des soignants (MFA) : indispensable en production, hors de portée du projet.
