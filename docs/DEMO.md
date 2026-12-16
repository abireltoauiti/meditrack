# Installation sur Ubuntu Desktop et démonstration

Tout tourne sur le poste (pas de VM, pas de tunnel SSH). Compter 30 à 40 minutes la première fois, surtout
pour télécharger les images. **Faire l'installation la veille** : le jour de la soutenance, seulement la partie 3.

Prérequis : Ubuntu 22.04 ou 24.04, 4 cœurs, 8 Go de RAM, 20 Go libres.

Tous les tests offensifs visent **uniquement** notre propre instance (cahier §6).

---

## 1. Outils (une seule fois)

```bash
sudo apt update && sudo apt install -y docker.io git openssl curl jq python3-pip
```
```bash
sudo usermod -aG docker $USER
```
```bash
newgrp docker
```
```bash
sudo snap install kubectl --classic
```
```bash
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube_latest_amd64.deb
```
```bash
sudo dpkg -i minikube_latest_amd64.deb
```

## 2. Cluster et déploiement (la veille)

**2.1 Cluster** (Calico, pour que les NetworkPolicies soient réellement appliquées) :
```bash
minikube start -p meditrack --driver=docker --container-runtime=containerd --cni=calico --cpus=4 --memory=5g
```

**2.2 Récupérer le dépôt :**
```bash
git clone https://github.com/<compte>/meditrack.git ~/meditrack && cd ~/meditrack
```

**2.3 Déployer** (construit l'image, génère les secrets hors du dépôt, applique les manifestes) :
```bash
deploy/scripts/deploy.sh
```
Attendu à la fin : `MediTrack … (base) déployé sur minikube/meditrack`.

**2.4 Contrôle d'admission** (Kyverno) :
```bash
deploy/scripts/install-kyverno.sh
```

**2.5 Preuve du durcissement** (admission, segmentation, application joignable) :
```bash
deploy/scripts/verify-hardening.sh
```
Attendu : `Result: 13 passed, 0 failed`.

**2.6 Supervision** (Loki, Alloy, Grafana) :
```bash
deploy/scripts/deploy-monitoring.sh
```

**2.7 Rejouer les attaques et vérifier les alertes** (environ 2 minutes) :
```bash
tests/detection/replay-attacks.sh
```
Attendu : `TOUTES LES VÉRIFICATIONS RÉUSSIES` et 4 alertes *firing*. Rapport : `tests/detection/out/detection-replay.md`.

**2.8 Dérouler le plan de réponse** (scénario B) :
```bash
tests/detection/incident-exercise.sh
```
Fiche d'incident : `tests/detection/out/incident-exercise.md`.

---

## 3. Le jour J

**3.1 Redémarrer le cluster** (s'il a été arrêté) :
```bash
minikube -p meditrack start
```
```bash
kubectl get pods -A | grep meditrack
```
Tout doit être `Running`.

**3.2 Ouvrir l'application** (laisser ce terminal ouvert) :
```bash
kubectl -n meditrack-app port-forward svc/api 8080:8080
```
Puis <http://localhost:8080>. Compte administrateur : `admin@meditrack.local`, mot de passe :
```bash
grep ADMIN_PASSWORD ~/.config/meditrack/secrets.env
```

**3.3 Ouvrir Grafana** (2ᵉ terminal) :
```bash
kubectl -n meditrack-monitoring port-forward svc/grafana 3000:3000
```
Puis <http://localhost:3000>, utilisateur `admin`, mot de passe :
```bash
grep GRAFANA ~/.config/meditrack/secrets.env
```
Tableau de bord : Dashboards → MediTrack → « MediTrack · Sécurité ». Alertes : Alerting → Alert rules.

---

## 4. Scénario de démonstration (10 minutes)

| # | Montrer | Commande ou action | Ce qu'on doit voir |
|---|---------|--------------------|--------------------|
| 1 | Les failles **avant** correction | ouvrir `docs/evidence/01-exploitation-avant-correctifs.txt` | empreintes bcrypt divulguées (F1), dossier d'Alice lu par Bob (F2), compte admin créé à l'inscription (F3) |
| 2 | L'historique prouve l'ordre | `git log --oneline --reverse` | `docs(security): registre…` **avant** chaque `fix(security): F…` |
| 3 | Le pipeline **bloque** | onglet Actions de GitHub, ou PR de démo (§5) | jobs rouges : SAST (F1), Secrets (F4), Dependencies (F5), IaC + Image (F6), DAST |
| 4 | Un secret est attrapé et **caviardé** | §5.a | `leaks found`, valeur `REDACTED`, code 1 |
| 5 | L'application est **durcie** | `deploy/scripts/verify-hardening.sh` | pods root ou `:latest` refusés, base injoignable sauf depuis l'API, appli joignable |
| 6 | Une charge non durcie est **refusée** | §5.c | message `R1 non-root…` ou `violates PodSecurity` |
| 7 | Une attaque est **détectée** | §5.e (un patient essaie 6 dossiers qui ne sont pas à lui) | Grafana : compteur « Dossiers d'autrui demandés », puis alerte `MeditrackRecordEnumeration` *firing* en moins d'une minute |
| 8 | Le plan de **réponse** | `tests/detection/incident-exercise.sh` | compte suspendu, son jeton refusé immédiatement (401) |
| 9 | Révoquer d'abord | `deploy/scripts/rotate-secrets.sh` | anciens jetons refusés après rotation |

---

## 5. Commandes de démonstration du pipeline (sans rien pousser)

**a) Un secret : Gitleaks le trouve et le caviarde.** La valeur est générée à l'exécution : ce guide ne contient
aucun secret que Gitleaks pourrait trouver dans le dépôt.
```bash
mkdir -p /tmp/demo-secret && printf 'JWT_SECRET = "%s"\n' "$(openssl rand -hex 24)" > /tmp/demo-secret/config.py
```
```bash
docker run --rm -v /tmp/demo-secret:/scan -v ~/meditrack/.gitleaks.toml:/cfg.toml:ro zricethezav/gitleaks:v8.30.1 dir /scan --config /cfg.toml --redact; echo "exit=$?"
```
Attendu : `leaks found: 1`, `exit=1`.

**b) Une dépendance vulnérable : Trivy casse avec le même seuil que la CI.**
```bash
mkdir -p /tmp/demo-vuln && echo "python-jose==3.3.0" > /tmp/demo-vuln/requirements.txt
```
```bash
docker run --rm -v /tmp/demo-vuln:/scan aquasec/trivy:0.76.2 fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 /scan; echo "exit=$?"
```

**c) Une charge non durcie est refusée à l'admission.**
```bash
kubectl -n meditrack-app run sloppy --image=busybox:latest -- sleep 3600
```
Attendu : `Error from server (Forbidden)` avec la règle violée.

**d) Avec une vraie PR** (à préparer la veille, la CI prend quelques minutes) : branche `demo/pipeline-bloque`,
dans `app/Dockerfile` remplacer `USER 10001:10001` par `USER root`, pousser, ouvrir la PR. Les jobs *Image* et
*IaC* sont rouges, la `Security gate` aussi : GitHub refuse la fusion. **Ne jamais fusionner cette PR.**

**e) Une attaque en direct, détectée.** Créer un patient depuis la page d'accueil de l'application
(ex. `demo@example.test`), puis dans un terminal (le `port-forward` 3.2 doit tourner) :
```bash
read -rsp "Mot de passe du patient de démo : " PW; echo
```
```bash
TOKEN=$(curl -s localhost:8080/api/auth/login -H 'Content-Type: application/json' -d "{\"email\":\"demo@example.test\",\"password\":\"$PW\"}" | jq -r .access_token)
```
```bash
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code} " localhost:8080/api/records/$((900+i)) -H "Authorization: Bearer $TOKEN"; done; echo
```
Attendu : `404 404 404 404 404 404` (F2 corrigée), puis dans Grafana l'alerte `MeditrackRecordEnumeration`.

Ne jamais pousser un faux secret dans une branche : Gitleaks parcourt **tout** l'historique, la branche rendrait
le contrôle rouge pour tout le monde.

---

## 6. Dépannage

| Symptôme | Cause probable | Correction |
|----------|----------------|------------|
| `permission denied … docker.sock` | groupe docker pas encore actif | `newgrp docker`, ou se déconnecter/reconnecter |
| pod `api` en `CrashLoopBackOff` | secret manquant | `kubectl -n meditrack-app logs deploy/api`, puis relancer `deploy/scripts/deploy.sh` |
| `ImagePullBackOff` sur postgres | réseau lent | `docker pull postgres:16-alpine` puis relancer `deploy.sh` |
| `nginx`/`busybox` « could not be tested » dans `verify-hardening.sh` | pods pas encore prêts | attendre 1 minute, relancer |
| le `port-forward` s'arrête | pod redémarré (rotation, redéploiement) | relancer la commande 3.2 |
| alertes jamais *firing* | supervision installée après le rejeu | relancer `tests/detection/replay-attacks.sh` |
| résolution DNS lente dans les pods | suffixe de recherche du réseau local | déjà corrigé : `ndots: 2` dans les manifestes |
