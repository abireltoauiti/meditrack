#!/usr/bin/env bash
# Rotation des secrets en service : étape « révoquer » de docs/security/05-procedure-revocation-purge.md.
#   - nouvelle clé JWT : tous les jetons émis avant la rotation deviennent invalides (401) ;
#   - nouveau mot de passe du rôle applicatif PostgreSQL : l'ancien ne permet plus de se connecter.
# Les anciennes valeurs sont conservées 1 h dans un fichier mode 600 pour un éventuel retour arrière,
# puis à supprimer. Aucune valeur n'est affichée.
#
#   deploy/scripts/rotate-secrets.sh
set -euo pipefail

PROFILE="${PROFILE:-meditrack}"
SECRETS_FILE="${SECRETS_FILE:-$HOME/.config/meditrack/secrets.env}"
[ -f "$SECRETS_FILE" ] || { echo "$SECRETS_FILE absent : lancer d'abord deploy/scripts/deploy.sh" >&2; exit 1; }
kubectl config use-context "${CONTEXT:-$PROFILE}" >/dev/null

umask 077
cp "$SECRETS_FILE" "$SECRETS_FILE.before-rotation"
set -a; . "$SECRETS_FILE"; set +a
NEW_JWT="$(openssl rand -base64 48 | tr -d '\n')"
NEW_DB="$(openssl rand -hex 24)"

echo "==> 1. Nouveau mot de passe du rôle meditrack_app dans PostgreSQL"
PG="$(kubectl -n meditrack-db get pod -l app=postgres -o jsonpath='{.items[0].metadata.name}')"
# Mot de passe passé par l'entrée standard, jamais en argument (invisible dans ps et l'historique).
printf "ALTER ROLE meditrack_app PASSWORD '%s';\n" "$NEW_DB" \
  | kubectl -n meditrack-db exec -i "$PG" -- psql -q -v ON_ERROR_STOP=1 -U postgres -d postgres >/dev/null
echo "    fait"

echo "==> 2. Fichier de secrets et Secrets Kubernetes"
sed -i -e "s|^JWT_SECRET=.*|JWT_SECRET=$NEW_JWT|" -e "s|^APP_DB_PASSWORD=.*|APP_DB_PASSWORD=$NEW_DB|" "$SECRETS_FILE"
set -a; . "$SECRETS_FILE"; set +a
PG_HOST=postgres.meditrack-db.svc.cluster.local
kubectl -n meditrack-db create secret generic postgres-credentials \
  --from-literal="POSTGRES_PASSWORD=$POSTGRES_PASSWORD" --from-literal="APP_DB_PASSWORD=$APP_DB_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n meditrack-app create secret generic api-secret \
  --from-literal="DATABASE_URL=postgresql+psycopg://meditrack_app:$APP_DB_PASSWORD@$PG_HOST:5432/meditrack" \
  --from-literal="JWT_SECRET=$JWT_SECRET" --from-literal="ADMIN_EMAIL=$ADMIN_EMAIL" \
  --from-literal="ADMIN_PASSWORD=$ADMIN_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "    fait"

echo "==> 3. Redémarrage de l'API avec les nouveaux secrets"
kubectl -n meditrack-app rollout restart deploy/api >/dev/null
kubectl -n meditrack-app rollout status deploy/api --timeout=180s

unset NEW_JWT NEW_DB JWT_SECRET APP_DB_PASSWORD POSTGRES_PASSWORD ADMIN_PASSWORD
echo
echo "Rotation terminée. Les jetons émis avant ce moment sont refusés (401)."
echo "Supprimer la sauvegarde une fois la vérification faite : shred -u $SECRETS_FILE.before-rotation"
