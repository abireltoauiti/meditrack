#!/usr/bin/env bash
# Preuves du cahier §4.5 (après deploy.sh et install-kyverno.sh) :
#   A. a non-hardened workload is REJECTED at admission (PSA and Kyverno);
#   B. network segmentation blocks forbidden flows and allows the needed ones;
#   C. the application is still reachable end to end after segmentation.
set -uo pipefail

pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
ko()  { echo "  FAIL  $*"; fail=$((fail+1)); }

# expect_rejected <description> <manifest on stdin>
expect_rejected() {
  local out
  if out="$(kubectl apply -f - 2>&1)"; then
    ko "$1 was ADMITTED"; echo "$out" | sed 's/^/        /'
  else
    ok "$1 was rejected"; echo "$out" | grep -oE '(R[0-9] [^.]*\.|violates PodSecurity[^:]*:[^;]*)' | head -6 | sed 's/^/        /'
  fi
}

echo "== A. Admission control =================================================="
expect_rejected "root + privileged pod (blocked by Pod Security Admission)" <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: evil-root, namespace: meditrack-app }
spec:
  containers:
    - name: c
      image: nginx:1.29
      securityContext: { privileged: true, runAsUser: 0 }
EOF

expect_rejected "PSA-compliant pod with :latest image, writable root FS, no limits (blocked by Kyverno)" <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: sloppy, namespace: meditrack-app }
spec:
  securityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: busybox:latest
      command: [sleep, "3600"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
EOF

expect_rejected "non-hardened Deployment (Kyverno autogen rule)" <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata: { name: sloppy-deploy, namespace: meditrack-app }
spec:
  selector: { matchLabels: { app: sloppy } }
  template:
    metadata: { labels: { app: sloppy } }
    spec:
      containers: [ { name: c, image: busybox } ]
EOF

# Positive control: the same policies admit a correctly hardened pod.
if kubectl apply -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: hardened-probe, namespace: meditrack-app, labels: { app: probe } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: busybox:1.37
      command: [sleep, "60"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources: { requests: { memory: 8Mi }, limits: { cpu: 50m, memory: 16Mi } }
EOF
then ok "hardened pod admitted (positive control)"; kubectl -n meditrack-app delete pod hardened-probe --wait=false >/dev/null
else ko "hardened pod was refused"; fi

echo
echo "== B. Network segmentation ==============================================="
# Les tests ci-dessous partent de l'intérieur des pods : ils n'ont de sens que si tout est prêt.
if kubectl wait --for=condition=Available --timeout=180s -n meditrack-app deploy/api >/dev/null 2>&1 \
   && kubectl wait --for=condition=Available --timeout=180s -n meditrack-db deploy/postgres >/dev/null 2>&1; then
  ok "all deployments Available"
else
  ko "deployments not Available: network results below would be meaningless"
  for ns in meditrack-app meditrack-db; do kubectl -n "$ns" get pods --no-headers; done | sed 's/^/        /'
  echo; echo "Result: $pass passed, $fail failed (stopped: application not ready)"; exit 1
fi
API="$(kubectl -n meditrack-app get pod -l app=api -o jsonpath='{.items[0].metadata.name}')"
PG="$(kubectl -n meditrack-db get pod -l app=postgres -o jsonpath='{.items[0].metadata.name}')"
DB=postgres.meditrack-db.svc.cluster.local
APISVC=api.meditrack-app.svc.cluster.local

# probe <ns> <pod> <hôte> <port> -> open | closed | error
# Connexion TCP avec 3 s de délai (nc de busybox, présent dans les deux images Alpine). « error » signifie
# que kubectl exec lui-même a échoué : ce n'est jamais lu comme « bloqué ».
probe() {
  local out
  out="$(kubectl -n "$1" exec "$2" -- sh -c "nc -z -w 3 '$3' '$4'; echo rc=\$?" 2>/dev/null)"
  case "$out" in *rc=0*) echo open ;; *rc=*) echo closed ;; *) echo error ;; esac
}
allowed() { case "$(probe "$@")" in open) ok "$2 -> $3:$4 allowed (needed)" ;;
                                    closed) ko "$2 -> $3:$4 blocked but needed" ;;
                                    *) ko "$2 -> $3:$4 could not be tested (exec failed)" ;; esac; }
denied()  { case "$(probe "$@")" in closed) ok "$2 -> $3:$4 blocked" ;;
                                    open) ko "$2 -> $3:$4 OPEN but should be blocked" ;;
                                    *) ko "$2 -> $3:$4 could not be tested (exec failed)" ;; esac; }

allowed meditrack-app "$API" "$DB"     5432
denied  meditrack-app "$API" 1.1.1.1   443    # pas de sortie Internet : pas d'exfiltration
denied  meditrack-db  "$PG"  "$APISVC" 8080   # la base ne parle à personne
denied  meditrack-db  "$PG"  1.1.1.1   443

echo
echo "== C. Application still reachable after segmentation ====================="
kubectl -n meditrack-app port-forward svc/api 18080:8080 >/dev/null 2>&1 &
pf=$!; trap 'kill $pf 2>/dev/null' EXIT; sleep 3
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(code http://127.0.0.1:18080/)" = 200 ]            && ok "GET / (interface) = 200"                 || ko "GET / failed"
[ "$(code http://127.0.0.1:18080/health)" = 200 ]      && ok "GET /health = 200 (api -> postgres)"     || ko "health failed"
[ "$(code http://127.0.0.1:18080/api/records)" = 401 ] && ok "GET /api/records sans jeton = 401"       || ko "records without token not refused"
[ "$(code http://127.0.0.1:18080/docs)" = 404 ]        && ok "GET /docs = 404 (documentation fermée)"  || ko "/docs exposed"

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
