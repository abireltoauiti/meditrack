#!/usr/bin/env bash
# Tests dynamiques de logique métier contre l'instance VIVANTE (cahier §4.6), là où un scanner générique
# ne voit rien : il ne sait pas qu'un patient ne doit pas lire le dossier d'un autre.
# Confirme F1, F2 et F3 sur la version vulnérable ; doit être entièrement vert après correction.
# Sortie : $OUT_DIR/business-logic.md ; code de retour 1 si une faille est présente.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
set -a; . "$OUT_DIR/seed.env"; set +a

pass=0; fail=0; rows=()
check() {   # id description attendu obtenu
  if [ "$3" = "$4" ]; then pass=$((pass+1)); rows+=("| $1 | $2 | $3 | $4 | conforme |")
  else fail=$((fail+1)); rows+=("| $1 | $2 | $3 | **$4** | **PRÉSENTE** |"); fi
}

# F2 : Bob (patient) demande le dossier d'Alice
check F2 "patient B lit le dossier du patient A" 404 \
  "$(status GET "/api/records/$ALICE_RECORD" "" -H "$(auth "$BOB_TOKEN")")"
check F2 "l'administrateur lit un dossier médical" 404 \
  "$(status GET "/api/records/$ALICE_RECORD" "" -H "$(auth "$ADMIN_TOKEN")")"
check F2 "la patiente A lit son propre dossier (témoin)" 200 \
  "$(status GET "/api/records/$ALICE_RECORD" "" -H "$(auth "$ALICE_TOKEN")")"

# F3 : inscription publique avec "role": "admin"
EVE="eve-$RUN@dast.test"; EVE_PW="Aa1-$(openssl rand -hex 12)"; mask "$EVE_PW"
code="$(status POST /api/auth/register "$(jq -nc --arg e "$EVE" --arg p "$EVE_PW" '{email:$e,password:$p,full_name:"Eve",role:"admin"}')")"
role="refusée ($code)"
if [ "$code" = 201 ]; then
  eve_token="$(api POST /api/auth/login "$(jq -nc --arg e "$EVE" --arg p "$EVE_PW" '{email:$e,password:$p}')" | jq -r .access_token)"
  role="$(api GET /api/auth/me "" -H "$(auth "$eve_token")" | jq -r .role)"
fi
case "$role" in admin) got=admin ;; *) got="pas admin" ;; esac
check F3 "inscription publique avec role=admin" "pas admin" "$got"

# F1 : injection UNION dans la recherche de patients (compte médecin)
payload="zzz') UNION SELECT id, email, password_hash FROM users --"
body="$(curl -sS -G "$BASE_URL/api/patients/search" --data-urlencode "q=$payload" -H "$(auth "$DOC_TOKEN")")"
if grep -q '\$2b\$' <<<"$body"; then got="empreintes divulguées"; else got="aucune fuite"; fi
check F1 "UNION SELECT ... password_hash FROM users" "aucune fuite" "$got"

# Contrôle d'accès de base
check — "liste des dossiers sans jeton" 401 "$(status GET /api/records)"
check — "recherche de patients par un patient" 403 \
  "$(status GET "/api/patients/search?q=a" "" -H "$(auth "$ALICE_TOKEN")")"

{
  echo "# Tests dynamiques de logique métier"
  echo
  echo "Cible : $BASE_URL (instance de test jetable). **$pass réussis, $fail en échec.**"
  echo
  echo "| Faille | Test | Attendu | Obtenu | Statut |"
  echo "|---|---|---|---|---|"
  printf '%s\n' "${rows[@]}"
} | tee "$OUT_DIR/business-logic.md"
[ "$fail" -eq 0 ]
