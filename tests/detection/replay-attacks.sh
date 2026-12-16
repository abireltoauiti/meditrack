#!/usr/bin/env bash
# Cahier §4.7 : « une attaque rejouée apparaît dans les journaux et déclenche le plan de réponse ».
#
# Rejoue quatre attaques contre NOTRE déploiement de test (cahier §6), puis vérifie toute la chaîne :
#   requête -> ligne JSON avec correlation ID -> Alloy -> Loki -> règle de détection -> alerte FIRING.
#
#   A. motifs d'injection dans la recherche de patients     -> MeditrackInjectionAttempt
#   B. un patient demande des dossiers qui ne sont pas à lui -> MeditrackRecordEnumeration
#   C. échecs de connexion répétés sur un compte             -> MeditrackLoginBruteForce
#   D. un patient essaie les fonctions d'administration      -> MeditrackRoleProbing
#
# Vérifie aussi que les valeurs d'attaque (charges, e-mail, jeton) ne sont PAS dans les journaux.
# Sortie : $OUT_DIR/detection-replay.md (preuve). Code de retour 0 seulement si tout est vérifié.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export OUT_DIR="${OUT_DIR:-$HERE/out}"
. "$HERE/../dast/lib.sh"
LOKI_URL="${LOKI_URL:-http://127.0.0.1:3100}"
ALERT_TIMEOUT="${ALERT_TIMEOUT:-240}"
REPORT="$OUT_DIR/detection-replay.md"
FAILED=0

PF_PIDS=()
cleanup() { for p in "${PF_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
forward() {   # namespace service port url-de-santé
  curl -fsS -o /dev/null "$4" 2>/dev/null && return 0
  kubectl -n "$1" port-forward "svc/$2" "$3:$3" >/dev/null 2>&1 & PF_PIDS+=($!)
  for _ in $(seq 1 30); do curl -fsS -o /dev/null "$4" 2>/dev/null && return 0; sleep 1; done
  echo "impossible de joindre $2 sur le port $3" >&2; exit 1
}
forward meditrack-app api 8080 "$BASE_URL/health"
forward meditrack-monitoring loki 3100 "$LOKI_URL/ready"

check() {   # description résultat(0/1)
  if [ "$2" = 0 ]; then echo "| PASS | $1 |" >> "$REPORT"; echo "  PASS  $1"
  else echo "| **FAIL** | $1 |" >> "$REPORT"; echo "  FAIL  $1"; FAILED=1; fi
}
# send MÉTHODE CHEMIN [args curl...] -> "statut correlation-id"
send() {
  curl -sS -o /dev/null -D - -X "$1" "$BASE_URL$2" "${@:3}" \
    | tr -d '\r' | awk 'tolower($1) ~ /^http\// {s=$2} tolower($1) == "x-correlation-id:" {c=$2} END {print s, c}'
}
loki_lines() {   # LogQL -> nombre de lignes depuis le début du rejeu
  curl -fsS -G "$LOKI_URL/loki/api/v1/query_range" --data-urlencode "query=$1" \
    --data-urlencode "start=$START_NS" --data-urlencode "limit=5000" \
    | jq '[.data.result[].values | length] | add // 0'
}
wait_lines() {   # LogQL minimum -> nombre final (les journaux arrivent quelques secondes après)
  local n=0
  for _ in $(seq 1 30); do n="$(loki_lines "$1")"; [ "$n" -ge "$2" ] && break; sleep 2; done
  echo "$n"
}

echo "==> Données de test (seed.sh : comptes aléatoires, un dossier par patient)"
"$HERE/../dast/seed.sh" >/dev/null
. "$OUT_DIR/seed.env"
START_NS="$(( $(date +%s) - 5 ))000000000"
NS='{namespace="meditrack-app", app="api"}'

{ echo "# Rejeu d'attaques et détection ($(date -u +%Y-%m-%dT%H:%M:%SZ))"; echo
  echo "Cible : déploiement de test de l'équipe (minikube). Run \`$RUN\`."; echo; } > "$REPORT"

BEFORE="$(curl -fsS "$LOKI_URL/prometheus/api/v1/alerts" \
  | jq -r '[.data.alerts[] | select(.state == "firing") | .labels.alertname] | unique | join(", ")')"
echo "    alertes actives avant le rejeu : ${BEFORE:-aucune}"
echo "Alertes actives **avant** le rejeu : ${BEFORE:-aucune}." >> "$REPORT"; echo >> "$REPORT"

echo "==> A. Motifs d'injection dans la recherche de patients (compte médecin)"
declare -a A_CIDS=()
{ echo "## A. Tentative d'injection"; echo; echo "| Requête | Statut | Correlation ID |"; echo "|---|---|---|"; } >> "$REPORT"
i=0
for payload in "' OR '1'='1" "zzz') UNION SELECT id, email, password_hash FROM users --" "<script>alert(1)</script>"; do
  i=$((i + 1))
  read -r st cid < <(send GET /api/patients/search -G --data-urlencode "q=$payload" -H "$(auth "$DOC_TOKEN")")
  A_CIDS+=("$cid"); echo "    requête $i -> HTTP $st, correlation $cid"
  echo "| A$i (motif $i) | $st | \`$cid\` |" >> "$REPORT"
done

echo "==> B. Bob demande le dossier d'Alice, puis 6 identifiants voisins"
read -r st B_CID < <(send GET "/api/records/$ALICE_RECORD" -H "$(auth "$BOB_TOKEN")")
B_STATUSES="$st"
for off in 1 2 3 4 5 6; do
  read -r st _cid < <(send GET "/api/records/$((ALICE_RECORD + 100 + off))" -H "$(auth "$BOB_TOKEN")")
  B_STATUSES="$B_STATUSES $st"
done
{ echo; echo "## B. Énumération de dossiers médicaux"; echo
  echo "Bob demande le dossier d'Alice puis 6 identifiants voisins. Statuts : \`$B_STATUSES\`."
  echo "Correlation ID de la première requête : \`$B_CID\`."; } >> "$REPORT"

echo "==> C. 12 connexions échouées sur un même compte"
VICTIM="replay-victim-$RUN@example.test"
C_STATUSES=""
for _ in $(seq 1 12); do
  read -r st _cid < <(send POST /api/auth/login -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg e "$VICTIM" --arg p "wrong-$(openssl rand -hex 4)" '{email:$e, password:$p}')")
  C_STATUSES="$C_STATUSES $st"
done
{ echo; echo "## C. Force brute sur un compte"; echo
  echo "12 connexions avec un mauvais mot de passe. Statuts :\`$C_STATUSES\`."; } >> "$REPORT"

echo "==> D. Bob (patient) essaie 6 fois les fonctions d'administration"
D_STATUSES=""
for _ in 1 2 3 4 5 6; do
  read -r st _cid < <(send GET /api/admin/users -H "$(auth "$BOB_TOKEN")")
  D_STATUSES="$D_STATUSES $st"
done
{ echo; echo "## D. Essai de fonctions d'un autre rôle"; echo
  echo "6 appels à \`/api/admin/users\` avec un jeton patient. Statuts :\`$D_STATUSES\`."; } >> "$REPORT"

echo "==> Vérifications"
{ echo; echo "## Vérifications"; echo; echo "| Résultat | Vérification |"; echo "|---|---|"; } >> "$REPORT"

all404=0; for s in $B_STATUSES; do [ "$s" = 404 ] || all404=1; done
check "B : chaque dossier d'autrui répond 404, le correctif F2 tient (obtenu :$B_STATUSES)" "$all404"
all403=0; for s in $D_STATUSES; do [ "$s" = 403 ] || all403=1; done
check "D : chaque appel admin d'un patient répond 403 (obtenu :$D_STATUSES)" "$all403"

cid="${A_CIDS[1]}"
n="$(wait_lines "$NS |= \"$cid\"" 2)"
check "A2 : le correlation ID \`$cid\` relie la requête et l'événement de sécurité ($n lignes)" "$([ "$n" -ge 2 ] && echo 0 || echo 1)"
n="$(wait_lines "$NS |= \"security.injection_attempt\" | json | event=\"security.injection_attempt\"" 3)"
check "A : $n événements injection_attempt (attendu ≥ 3)" "$([ "$n" -ge 3 ] && echo 0 || echo 1)"
n="$(wait_lines "$NS |= \"$B_CID\" |= \"security.access_denied\"" 1)"
check "B : l'événement access_denied porte le correlation ID de la requête de Bob" "$([ "$n" -ge 1 ] && echo 0 || echo 1)"
n="$(wait_lines "$NS |= \"security.auth_failed\" | json | event=\"security.auth_failed\"" 12)"
check "C : $n événements auth_failed (attendu ≥ 12)" "$([ "$n" -ge 12 ] && echo 0 || echo 1)"
n="$(wait_lines "$NS |= \"security.role_denied\" | json | event=\"security.role_denied\"" 6)"
check "D : $n événements role_denied (attendu ≥ 6)" "$([ "$n" -ge 6 ] && echo 0 || echo 1)"

leak=0
for needle in "UNION SELECT" "<script>" "OR '1'='1" "$VICTIM" "${BOB_TOKEN:0:24}" "Diagnostic de test"; do
  c="$(loki_lines "{namespace=~\"meditrack-.+\"} |= \"$(printf '%s' "$needle" | sed 's/\\/\\\\/g; s/"/\\"/g')\"")"
  [ "$c" = 0 ] || { leak=1; echo "    trouvé dans les journaux : une valeur qui ne doit pas y être (${#needle} caractères)"; }
done
check "Aucune charge, adresse e-mail, jeton ni donnée médicale dans les journaux (6 valeurs cherchées)" "$leak"

echo "    attente des alertes (règles évaluées toutes les 15 s, jusqu'à ${ALERT_TIMEOUT} s)..."
want="MeditrackInjectionAttempt MeditrackRecordEnumeration MeditrackLoginBruteForce MeditrackRoleProbing"
deadline=$(( $(date +%s) + ALERT_TIMEOUT ))
while :; do
  alerts="$(curl -fsS "$LOKI_URL/prometheus/api/v1/alerts")"
  missing=""
  for a in $want; do
    jq -e --arg a "$a" '.data.alerts[] | select(.labels.alertname == $a and .state == "firing")' <<<"$alerts" >/dev/null || missing="$missing $a"
  done
  [ -z "$missing" ] && break
  [ "$(date +%s)" -ge "$deadline" ] && break
  sleep 5
done
for a in $want; do
  line="$(jq -r --arg a "$a" '[.data.alerts[] | select(.labels.alertname == $a)][0]
    | if . == null then "absente" else "\(.state) depuis \(.activeAt) (gravité \(.labels.severity), valeur \(.value))" end' <<<"$alerts")"
  check "Alerte $a : $line" "$([[ "$line" == firing* ]] && echo 0 || echo 1)"
done

{ echo; echo "## Suite"; echo
  echo "Une alerte *firing* déclenche le plan de réponse : \`docs/security/06-plan-reponse-incident.md\`"
  echo "(un scénario par règle). Exercice déroulé : \`tests/detection/incident-exercise.sh\`."; } >> "$REPORT"

echo
echo "Rapport : $REPORT"
[ "$FAILED" = 0 ] && echo "TOUTES LES VÉRIFICATIONS RÉUSSIES" || { echo "DES VÉRIFICATIONS ONT ÉCHOUÉ"; exit 1; }
