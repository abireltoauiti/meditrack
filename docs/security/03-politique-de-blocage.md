# Politique de blocage du pipeline

Le pipeline (`.github/workflows/ci.yml`) contient une étape de sécurité de cinq contrôles, plus les tests
dynamiques. Chaque contrôle est un job séparé qui peut casser le build ; le job **Security gate** ne réussit
que si tous ont réussi. La branche `main` est protégée : pull request obligatoire et `Security gate` requis,
sans dérogation pour les administrateurs.

## Seuils, et pourquoi ceux-là

| Contrôle | Outil | Casse le build si… | Justification |
|----------|-------|--------------------|---------------|
| SAST | Semgrep (`p/python`, `p/fastapi`, règles `.semgrep/`) | un résultat de gravité **ERROR** | ERROR = motif exploitable (injection, désérialisation, `eval`). Les WARNING/INFO sont conservés dans le rapport SARIF mais ne bloquent pas : trop de faux positifs pour un blocage automatique, revus à la main. |
| Dépendances | Trivy fs | une CVE **HIGH ou CRITICAL avec correctif disponible** | Corriger coûte une montée de version. Une CVE sans correctif ne peut pas être corrigée par l'équipe : la bloquer empêcherait toute livraison sans gain ; elle est suivie dans le rapport JSON et, si elle nous touche, dans le registre des exceptions. |
| Secrets | Gitleaks, **tout l'historique**, sortie caviardée | **un seul** secret détecté | Un secret n'a pas de « gravité acceptable » : présent dans l'historique, il est déjà compromis. Le caviardage (`--redact`) évite que le journal de la CI le divulgue une deuxième fois. |
| IaC | Trivy config (Dockerfile, manifestes Kubernetes) | une mauvaise configuration **HIGH ou CRITICAL** | HIGH couvre root, conteneur privilégié, capacités ajoutées, absence de limites : ce qui fait d'une faille applicative une compromission du nœud. |
| Image | Trivy image + 2 vérifications maison | CVE HIGH/CRITICAL corrigeable, **secret embarqué**, image **root**, ou image qui ne démarre pas en lecture seule sans capacité | Une image root ou modifiable annule le durcissement Kubernetes ; on le vérifie avant le déploiement, sur l'image réelle. |
| DAST | ZAP (scan API authentifié) + tests de logique métier | une alerte ZAP **High**, ou un test de logique métier qui échoue | ZAP ne sait pas qu'un patient ne doit pas lire le dossier d'un autre : les tests de logique métier couvrent F2 et F3, que seul un test qui connaît les rôles peut confirmer. |
| Tests | pytest | un test qui échoue | les tests de régression `test_f*` empêchent le retour d'une faille corrigée. |

## Exceptions tolérées

Une exception n'est acceptée que si elle est **inscrite** dans [`04-registre-des-exceptions.md`](04-registre-des-exceptions.md)
avec : la règle ou la CVE, le périmètre (fichier ou paquet), la justification, le responsable et une **date
d'expiration**.

- Exceptions Trivy : `.trivyignore.yaml`, format YAML qui impose `paths` et `expired_at`. Après la date,
  l'exception n'a plus d'effet et le build recasse : on ne peut pas l'oublier.
- Exceptions Semgrep : commentaire `# nosemgrep: <règle>` sur la ligne, **avec** la référence `EXC-xxx`.
- Gitleaks : **aucune exception** pour un vrai secret. Seuls les faux positifs documentés (valeurs d'exemple)
  sont dans l'`allowlist` de `.gitleaks.toml`.

## Échéances de correction

| Gravité | Délai maximal (exception comprise) |
|---------|------------------------------------|
| Secret exposé | immédiat : révoquer d'abord, purger ensuite (`05-procedure-revocation-purge.md`) |
| CRITICAL | 7 jours |
| HIGH | 30 jours |
| MEDIUM | traité au prochain cycle, non bloquant |

Ces délais suivent l'usage courant (ex. « Known Exploited Vulnerabilities » de la CISA : 2 à 3 semaines). Pour
un projet de quelques semaines, une exception de plus de 30 jours reviendrait à ne jamais corriger.

## Ce que cette politique ne garantit pas

Un pipeline vert ne prouve pas que l'application est sûre :
- Semgrep ne voit que les motifs qu'il connaît (F2 et F3, purement logiques, lui échappent) ;
- Trivy ne connaît que les CVE publiées ;
- ZAP n'explore que ce qu'on lui montre (spécification OpenAPI, un seul compte) ;
- les seuils (HIGH, ERROR) sont des compromis : une faille MEDIUM bien placée peut suffire à un attaquant.
