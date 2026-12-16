#!/usr/bin/env bash
# Crée les comptes et données de test du scan dynamique, avec des mots de passe aléatoires (jamais
# committés) : un administrateur (compte initial du Secret), un médecin, deux patients, un dossier chacun.
# Sortie : $OUT_DIR/seed.env (jetons et identifiants), lu par business-logic.sh et zap-scan.sh.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
SECRETS_FILE="${SECRETS_FILE:-$HOME/.config/meditrack/secrets.env}"
ADMIN_EMAIL="$(grep '^ADMIN_EMAIL=' "$SECRETS_FILE" | cut -d= -f2-)"
ADMIN_PASSWORD="$(grep '^ADMIN_PASSWORD=' "$SECRETS_FILE" | cut -d= -f2-)"
mask "$ADMIN_PASSWORD"

RUN="$(openssl rand -hex 4)"
pw() { local p; p="Aa1-$(openssl rand -hex 12)"; mask "$p"; echo "$p"; }
token() { api POST /api/auth/login "$(jq -nc --arg e "$1" --arg p "$2" '{email:$e,password:$p}')" | jq -r .access_token; }

ADMIN_TOKEN="$(token "$ADMIN_EMAIL" "$ADMIN_PASSWORD")"; mask "$ADMIN_TOKEN"

DOC_EMAIL="doc-$RUN@dast.test"; DOC_PW="$(pw)"
api POST /api/admin/users "$(jq -nc --arg e "$DOC_EMAIL" --arg p "$DOC_PW" \
  '{email:$e,password:$p,full_name:"Dr Test DAST",role:"doctor"}')" -H "$(auth "$ADMIN_TOKEN")" >/dev/null
DOC_TOKEN="$(token "$DOC_EMAIL" "$DOC_PW")"; mask "$DOC_TOKEN"

declare -A TOK ID REC
for who in alice bob; do
  email="$who-$RUN@dast.test"; p="$(pw)"
  ID[$who]="$(api POST /api/auth/register "$(jq -nc --arg e "$email" --arg p "$p" --arg n "Patient ${who^}" \
    '{email:$e,password:$p,full_name:$n}')" | jq -r .id)"
  TOK[$who]="$(token "$email" "$p")"; mask "${TOK[$who]}"
  REC[$who]="$(api POST /api/records "$(jq -nc --argjson id "${ID[$who]}" --arg w "$who" \
    '{patient_id:$id,diagnosis:("Diagnostic de test " + $w),notes:"donnée de test DAST"}')" \
    -H "$(auth "$DOC_TOKEN")" | jq -r .id)"
done

umask 077
cat > "$OUT_DIR/seed.env" <<ENV
ADMIN_TOKEN=$ADMIN_TOKEN
DOC_TOKEN=$DOC_TOKEN
ALICE_TOKEN=${TOK[alice]}
BOB_TOKEN=${TOK[bob]}
ALICE_ID=${ID[alice]}
ALICE_RECORD=${REC[alice]}
BOB_RECORD=${REC[bob]}
RUN=$RUN
ENV
echo "Données de test créées (run $RUN) : 1 médecin, 2 patients, 2 dossiers. Jetons dans $OUT_DIR/seed.env"
