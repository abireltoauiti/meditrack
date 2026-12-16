# Déploiement orchestré et durci (cahier §4.5)

Cluster local **minikube** (profil `meditrack`, pilote Docker, CNI **Calico**). Pas de ressource cloud : le
cahier accepte un cluster local. Installation pas à pas : [`../docs/DEMO.md`](../docs/DEMO.md).

```
deploy/
├── k8s/base/                       manifestes (kustomize)
│   ├── namespaces.yaml             meditrack-app, meditrack-db + Pod Security « restricted »
│   ├── postgres.yaml               PostgreSQL 16, rôle applicatif non superutilisateur
│   ├── api.yaml                    API + interface web
│   └── network-policies.yaml       refus par défaut, puis api -> postgres et DNS
├── k8s/overlays/dast/              CI uniquement : OpenAPI exposée, jetons de 2 h
├── k8s/policies/                   Kyverno : 7 règles d'admission (R1-R7), fail closed
├── k8s/monitoring/                 Alloy, Loki (4 règles), Grafana (tableau « MediTrack · Sécurité »)
└── scripts/
    ├── deploy.sh                   image + secrets générés hors dépôt + manifestes
    ├── install-kyverno.sh          Kyverno (version épinglée, empreinte SHA-256 vérifiée) + politique
    ├── verify-hardening.sh         preuves : rejets d'admission, segmentation, appli joignable
    ├── deploy-monitoring.sh        supervision (+ règle réseau vers l'API Kubernetes, générée)
    └── rotate-secrets.sh           rotation : nouvelle clé JWT, nouveau mot de passe BD
```

## Règles d'admission Kyverno

| Règle | Exigence |
|-------|----------|
| R1 | `runAsNonRoot: true` |
| R2 | `allowPrivilegeEscalation: false` |
| R3 | `drop: [ALL]`, aucune capacité ajoutée |
| R4 | `readOnlyRootFilesystem: true` |
| R5 | image avec étiquette explicite ou digest, jamais `:latest` |
| R6 | limites CPU/mémoire et requête mémoire |
| R7 | `automountServiceAccountToken: false` (seule exception : Alloy, EXC-001) |

## Segmentation

| Source | Destination | Port | Raison |
|--------|-------------|------|--------|
| tout client | api | 8080 | point d'entrée |
| api | postgres | 5432 | persistance |
| api | kube-dns | 53 | résolution de noms |
| alloy, grafana | loki | 3100 | journaux |
| alloy | API Kubernetes | 443/6443 | lecture des journaux (règle générée) |

Tout le reste est bloqué : l'API ne joint pas Internet (pas d'exfiltration), PostgreSQL ne joint personne.

## Limites

- `port-forward` sert à la démonstration : son trafic entre par le kubelet et n'est pas soumis aux NetworkPolicies.
  Un Ingress avec TLS serait la cible en production.
- Un seul nœud : pas de haute disponibilité.
- Secrets Kubernetes seulement encodés en base64 dans etcd : chiffrement au repos ou coffre externe à prévoir.
