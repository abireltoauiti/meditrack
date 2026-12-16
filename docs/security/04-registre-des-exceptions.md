# Registre des exceptions

Toute dérogation à la politique de blocage est inscrite ici **avant** d'être appliquée (voir
[03-politique-de-blocage.md](03-politique-de-blocage.md)). Une exception sans date d'expiration est refusée.

| ID | Contrôle | Objet | Périmètre | Justification | Responsable | Expire le |
|----|----------|-------|-----------|---------------|-------------|-----------|
| EXC-001 | Admission (Kyverno R7) | jeton de compte de service monté | pod `alloy`, namespace `meditrack-monitoring` | le collecteur lit les journaux par l'API Kubernetes ; RBAC limité à `get/list/watch pods` et `get pods/log` dans les namespaces MediTrack. Alternative refusée : DaemonSet privilégié avec `hostPath`. | équipe observabilité | 2027-03-31 |
| EXC-002 | Image | image de base `python:3.13-alpine` référencée par étiquette, pas par digest | `app/Dockerfile` | l'étiquette suit les correctifs de sécurité d'Alpine ; le scan Trivy de chaque build compense. À épingler par digest avec mise à jour automatique (Dependabot/Renovate). | équipe CI | 2027-02-28 |
| EXC-003 | IaC (Trivy KSV-0109, HIGH) | « secret dans un ConfigMap » | `deploy/k8s/base/postgres.yaml` uniquement | faux positif : `PASSWORD :'app_pw'` est une variable psql, la valeur vient du Secret à l'exécution. Portée limitée au fichier pour garder la règle active ailleurs. | équipe déploiement | 2027-01-15 |
