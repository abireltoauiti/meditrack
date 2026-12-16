#!/usr/bin/env bash
# Scan OWASP ZAP authentifié de l'API MediTrack, dans l'environnement DAST jetable (cahier §4.6).
#  - la spécification OpenAPI (exposée seulement par l'overlay DAST) donne à ZAP toutes les routes ;
#  - ZAP_AUTH_HEADER_VALUE ajoute le jeton du MÉDECIN à chaque requête (scan authentifié : le médecin
#    a accès à la recherche de patients, la surface de F1) ;
#  - politique (docs/security/03) : une alerte High fait échouer l'étape.
# Lit $OUT_DIR/seed.env (seed.sh). Rapports : $OUT_DIR/zap.{html,json,md}, zap-summary.md
set -uo pipefail
. "$(dirname "$0")/lib.sh"
set -a; . "$OUT_DIR/seed.env"; set +a

ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable:2.17.0}"
MAX_MIN="${ZAP_MAX_SCAN_MINUTES:-8}"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"
chmod 777 "$OUT_ABS"   # le conteneur ZAP tourne avec l'uid 1000

curl -fsS "$BASE_URL/openapi.json" -o "$OUT_ABS/openapi.json" \
  || { echo "spécification OpenAPI introuvable (overlay DAST appliqué ?)"; exit 3; }

echo "==> Scan ZAP authentifié de l'API"
docker run --rm --network host -v "$OUT_ABS:/zap/wrk:rw" \
  -e ZAP_AUTH_HEADER_VALUE="Bearer $DOC_TOKEN" \
  "$ZAP_IMAGE" zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -O "$BASE_URL" \
    -J zap.json -r zap.html -w zap.md -I \
    -z "-config scanner.threadPerHost=2 -config ascan.maxScanDurationInMins=$MAX_MIN"
echo "    zap-api-scan exit=$?"

python3 - "$OUT_ABS" <<'PY'
import json, os, sys
out = sys.argv[1]
risk = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
path = os.path.join(out, "zap.json")
if not os.path.exists(path):
    print("rapport ZAP absent"); sys.exit(1)
high, other = [], {}
for site in json.load(open(path)).get("site", []):
    for a in site.get("alerts", []):
        r = risk.get(a["riskcode"], a["riskcode"])
        for i in a.get("instances", []):
            if r == "High":
                where = f'{i.get("method","")} {i.get("uri","").split("?")[0]} [{i.get("param","")}]'
                high.append(f'| {a["name"]} (plugin {a["pluginid"]}, CWE-{a.get("cweid","?")}) | `{where}` | {(i.get("evidence") or "").strip()[:60]} |')
            else:
                other[(r, a["name"])] = other.get((r, a["name"]), 0) + 1
order = ["High", "Medium", "Low", "Info"]
md = ["# Scan ZAP authentifié (compte médecin)", "", f"**Alertes High bloquantes : {len(high)}**", "",
      "| Alerte | Où | Preuve |", "|---|---|---|", *(high or ["| aucune | | |"]), "",
      "## Medium / Low / Info (non bloquantes, revues à la main)", "", "| Risque | Alerte | Instances |", "|---|---|---|",
      *[f"| {r} | {n} | {c} |" for (r, n), c in sorted(other.items(), key=lambda kv: order.index(kv[0][0]))]]
open(os.path.join(out, "zap-summary.md"), "w").write("\n".join(md) + "\n")
print("\n".join(md))
sys.exit(1 if high else 0)
PY
