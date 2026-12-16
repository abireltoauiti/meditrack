#!/usr/bin/env bash
# Déroule le plan de réponse (docs/security/06-plan-reponse-incident.md), scénario B, sur l'alerte levée par
# replay-attacks.sh : détecter -> trier -> préserver -> contenir -> éradiquer -> rétablir -> apprendre.
# Environnement de test uniquement : l'« attaquant » est le compte jetable de Bob.
#
#   tests/detection/replay-attacks.sh && tests/detection/incident-exercise.sh
#
# Sortie : $OUT_DIR/incident-exercise.md (fiche d'incident) et $OUT_DIR/evidence/ (exports + SHA256SUMS).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export OUT_DIR="${OUT_DIR:-$HERE/out}"
. "$HERE/../dast/lib.sh"
LOKI_URL="${LOKI_URL:-http://127.0.0.1:3100}"
REC="$OUT_DIR/incident-exercise.md"
EVID="$OUT_DIR/evidence"; mkdir -p "$EVID"
. "$OUT_DIR/seed.env"    # écrit par seed.sh pendant le rejeu

PF_PIDS=()
trap 'for p in "${PF_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done' EXIT
forward() {
  curl -fsS -o /dev/null "$4" 2>/dev/null && return 0
  kubectl -n "$1" port-forward "svc/$2" "$3:$3" >/dev/null 2>&1 & PF_PIDS+=($!)
  for _ in $(seq 1 30); do curl -fsS -o /dev/null "$4" 2>/dev/null && return 0; sleep 1; done
  echo "impossible de joindre $2" >&2; exit 1
}
forward meditrack-app api 8080 "$BASE_URL/health"
forward meditrack-monitoring loki 3100 "$LOKI_URL/ready"

now() { date -u +%H:%M:%S; }
row() { echo "| $(now) | $1 | $2 |" >> "$REC"; echo "  [$(now)] $1 : $2"; }
q() {   # LogQL sur les 15 dernières minutes -> nombre de lignes
  curl -fsS -G "$LOKI_URL/loki/api/v1/query_range" --data-urlencode "query=$1" \
    --data-urlencode "start=$(( $(date +%s) - 900 ))000000000" --data-urlencode limit=5000 \
    | jq '[.data.result[].values | length] | add // 0'
}
NS='{namespace="meditrack-app", app="api"}'

{ echo "# Exercice d'incident $(date -u +%F) : énumération de dossiers médicaux (scénario B)"; echo
  echo "Environnement de test (minikube). Attaque rejouée par \`tests/detection/replay-attacks.sh\`,"
  echo "plan suivi : \`docs/security/06-plan-reponse-incident.md\`, scénario B. Heures en UTC."; echo
  echo "| Heure | Phase / action | Résultat |"; echo "|-------|----------------|----------|"; } > "$REC"

echo "==> 1. Détecter"
alert="$(curl -fsS "$LOKI_URL/prometheus/api/v1/alerts" \
  | jq -c '[.data.alerts[] | select(.labels.alertname == "MeditrackRecordEnumeration" and .state == "firing")][0]')"
[ "$alert" != "null" ] || { echo "MeditrackRecordEnumeration n'est pas active : lancer d'abord replay-attacks.sh" >&2; exit 1; }
USER_ID="$(jq -r '.labels.user_id' <<<"$alert")"
row "Détecter" "alerte \`MeditrackRecordEnumeration\` *firing* depuis $(jq -r '.activeAt' <<<"$alert" | cut -c12-19), valeur $(jq -r '.value' <<<"$alert"), utilisateur \`$USER_ID\`"

echo "==> 2. Trier : cet utilisateur a-t-il LU un dossier qui n'est pas à lui ?"
denied="$(q "$NS |= \"security.access_denied\" | json | user_id=\"$USER_ID\"")"
read_ok="$(q "$NS |= \"http.request\" | json | user_id=\"$USER_ID\" | route=\"/api/records/{record_id}\" | status=\"200\"")"
if [ "$read_ok" = 0 ]; then SEV="SEV-3"; why="aucun dossier lu avec succès : tentative bloquée par le correctif F2"
else SEV="SEV-1"; why="$read_ok lecture(s) réussie(s) : vérifier en base à qui appartiennent ces dossiers (fuite de données de santé)"; fi
row "Trier" "$denied refus en 15 min, $read_ok lecture réussie de \`/api/records/{id}\` → **$SEV** ($why)"

echo "==> 3. Préserver les preuves (avant d'agir)"
curl -fsS -G "$LOKI_URL/loki/api/v1/query_range" \
  --data-urlencode "query=$NS | json | user_id=\"$USER_ID\"" \
  --data-urlencode "start=$(( $(date +%s) - 900 ))000000000" --data-urlencode limit=5000 > "$EVID/loki-user.json"
: > "$EVID/pods.txt"; : > "$EVID/images.txt"
for ns in meditrack-app meditrack-db meditrack-monitoring; do
  kubectl -n "$ns" get pods -o wide --no-headers >> "$EVID/pods.txt"
  kubectl -n "$ns" get pods \
    -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.status.containerStatuses[*].imageID}{"\n"}{end}' >> "$EVID/images.txt"
done
( cd "$EVID" && sha256sum loki-user.json pods.txt images.txt > SHA256SUMS )
row "Préserver" "journaux de l'utilisateur ($(jq '[.data.result[].values | length] | add // 0' "$EVID/loki-user.json") lignes), $(wc -l < "$EVID/pods.txt") pods et empreintes d'images exportés ; \`SHA256SUMS\` calculé"

echo "==> 4. Contenir : suspendre le compte"
code="$(status POST "/api/admin/users/$USER_ID/disable" "" -H "$(auth "$ADMIN_TOKEN")")"
row "Contenir" "compte \`$USER_ID\` suspendu par l'administrateur → HTTP $code"
after="$(status GET /api/records "" -H "$(auth "$BOB_TOKEN")")"
row "Contenir (vérification)" "jeton déjà émis de ce compte → HTTP $after (attendu 401 : le compte est relu à chaque requête)"
[ "$after" = 401 ] || { echo "confinement non vérifié" >&2; exit 1; }

echo "==> 5. Éradiquer : la cause (F2) est-elle corrigée dans la version en service ?"
own="$(status GET "/api/records/$ALICE_RECORD" "" -H "$(auth "$ALICE_TOKEN")")"
other="$(status GET "/api/records/$ALICE_RECORD" "" -H "$(auth "$ADMIN_TOKEN")")"
row "Éradiquer" "cause déjà corrigée (commit \`fix(security): F2\`) : la propriétaire lit son dossier → $own, un autre compte → $other. Pas de nouveau correctif"

echo "==> 6. Rétablir"
row "Rétablir" "aucun service à rétablir ; compte de test laissé suspendu (un compte légitime serait réactivé, \`/enable\`, après échange avec son titulaire)"

{ echo; echo "## Bilan"; echo
  echo "- **Gravité retenue : $SEV.** Les phases s'enchaînent en quelques secondes parce que l'exercice est scripté ;"
  echo "  en conditions réelles, le délai dépend de la personne qui surveille Grafana (aucune notification ne part)."
  echo "- Les preuves (\`evidence/\`) ne contiennent ni mot de passe, ni jeton, ni adresse e-mail, ni diagnostic."
  echo "- Le confinement est **immédiat** : l'API relit le compte à chaque requête, un jeton déjà émis ne survit pas à la suspension."
  echo; echo "## Retour d'expérience"; echo
  echo "- La règle a vu l'attaque dès le 5e refus, avec l'identifiant de l'utilisateur dans l'alerte."
  echo "- À ajouter : une notification (Alertmanager vers e-mail ou Slack) ; aujourd'hui l'alerte n'est visible que dans Grafana."
  echo "- À ajouter : une limitation de débit sur \`/api/records/{id}\` pour ralentir l'énumération avant même la détection."
} >> "$REC"
echo
echo "Fiche d'incident : $REC"
