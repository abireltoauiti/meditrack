#!/usr/bin/env bash
# Construit l'image, la charge dans le cluster, crée les secrets d'exécution et applique les manifestes.
#
#   deploy/scripts/deploy.sh                            # poste : minikube, profil « meditrack »
#   CLUSTER=kind OVERLAY=dast deploy/scripts/deploy.sh  # CI : cluster kind jetable pour le DAST
#
# Secrets (cahier §4.4) : générés une fois avec un générateur cryptographique dans $SECRETS_FILE
# (mode 600, hors du dépôt), puis poussés dans le cluster comme Secrets Kubernetes. Ils n'apparaissent
# jamais dans Git, dans l'image, ni dans la sortie de ce script.
set -euo pipefail

CLUSTER="${CLUSTER:-minikube}"           # minikube | kind
PROFILE="${PROFILE:-meditrack}"          # profil minikube / nom du cluster kind
OVERLAY="${OVERLAY:-base}"               # base | dast
SECRETS_FILE="${SECRETS_FILE:-$HOME/.config/meditrack/secrets.env}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

case "$CLUSTER" in
  minikube) CONTEXT="$PROFILE" ;;
  kind)     CONTEXT="kind-$PROFILE" ;;
  *) echo "CLUSTER doit valoir minikube ou kind" >&2; exit 2 ;;
esac
case "$OVERLAY" in
  base) RESOURCE="../../base" ;;
  dast) RESOURCE="../dast" ;;
  *) echo "OVERLAY doit valoir base ou dast" >&2; exit 2 ;;
esac

TAG="$(git rev-parse --short=12 HEAD)"
git diff --quiet HEAD -- app || TAG="$TAG-dirty"
IMAGE="meditrack/api:$TAG"
kubectl config use-context "$CONTEXT" >/dev/null

echo "==> Construction de l'image $IMAGE"
docker build -q -t "$IMAGE" app

echo "==> Chargement des images dans $CLUSTER ($PROFILE)"
docker image inspect postgres:16-alpine >/dev/null 2>&1 || docker pull -q postgres:16-alpine
for img in "$IMAGE" $([ "$CLUSTER" = minikube ] && echo postgres:16-alpine); do
  if [ "$CLUSTER" = kind ]; then
    kind load docker-image "$img" --name "$PROFILE" >/dev/null
  else
    minikube -p "$PROFILE" image load "$img"
  fi
  echo "    $img chargée"
done

echo "==> Secrets d'exécution"
if [ ! -f "$SECRETS_FILE" ]; then
  mkdir -p "$(dirname "$SECRETS_FILE")"
  ( umask 077
    { echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
      echo "APP_DB_PASSWORD=$(openssl rand -hex 24)"
      echo "JWT_SECRET=$(openssl rand -base64 48 | tr -d '\n')"
      echo "ADMIN_EMAIL=admin@meditrack.local"
      echo "ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '\n/+=')"
    } > "$SECRETS_FILE" )
  echo "    $SECRETS_FILE généré (mode 600)"
else
  echo "    $SECRETS_FILE réutilisé"
fi
set -a; . "$SECRETS_FILE"; set +a

kubectl apply -f deploy/k8s/base/namespaces.yaml >/dev/null
PG_HOST=postgres.meditrack-db.svc.cluster.local
apply_secret() {   # namespace nom clé=valeur...
  local ns="$1" name="$2"; shift 2
  local args=()
  for kv in "$@"; do args+=("--from-literal=$kv"); done
  kubectl -n "$ns" create secret generic "$name" "${args[@]}" --dry-run=client -o yaml \
    | kubectl apply -f - >/dev/null
  echo "    secret $ns/$name appliqué"
}
apply_secret meditrack-db postgres-credentials \
  "POSTGRES_PASSWORD=$POSTGRES_PASSWORD" \
  "APP_DB_PASSWORD=$APP_DB_PASSWORD"
apply_secret meditrack-app api-secret \
  "DATABASE_URL=postgresql+psycopg://meditrack_app:$APP_DB_PASSWORD@$PG_HOST:5432/meditrack" \
  "JWT_SECRET=$JWT_SECRET" \
  "ADMIN_EMAIL=$ADMIN_EMAIL" \
  "ADMIN_PASSWORD=$ADMIN_PASSWORD"

echo "==> Application des manifestes ($OVERLAY)"
GEN="$ROOT/deploy/k8s/overlays/.generated"   # ignoré par Git, ne fait qu'épingler l'étiquette d'image
mkdir -p "$GEN"
cat > "$GEN/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - $RESOURCE
images:
  - { name: meditrack/api, newTag: "$TAG" }
EOF
kubectl apply -k "$GEN"

echo "==> Attente des déploiements"
kubectl -n meditrack-db  rollout status deploy/postgres --timeout=300s
kubectl -n meditrack-app rollout status deploy/api      --timeout=300s

echo
echo "MediTrack $TAG ($OVERLAY) déployé sur $CLUSTER/$PROFILE."
echo "Boutique : kubectl -n meditrack-app port-forward svc/api 8080:8080   puis http://localhost:8080"
echo "Admin    : $ADMIN_EMAIL, mot de passe : grep ADMIN_PASSWORD $SECRETS_FILE"
