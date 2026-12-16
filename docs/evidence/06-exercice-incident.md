# Exercice d'incident 2026-12-16 : énumération de dossiers médicaux (scénario B)

Environnement de test (minikube). Attaque rejouée par `tests/detection/replay-attacks.sh`,
plan suivi : `docs/security/06-plan-reponse-incident.md`, scénario B. Heures en UTC.

| Heure | Phase / action | Résultat |
|-------|----------------|----------|
| 22:20:57 | Détecter | alerte `MeditrackRecordEnumeration` *firing* depuis 22:20:20, valeur 7e+00, utilisateur `4` |
| 22:20:57 | Trier | 7 refus en 15 min, 0 lecture réussie de `/api/records/{id}` → **SEV-3** (aucun dossier lu avec succès : tentative bloquée par le correctif F2) |
| 22:20:59 | Préserver | journaux de l'utilisateur (26 lignes), 5 pods et empreintes d'images exportés ; `SHA256SUMS` calculé |
| 22:20:59 | Contenir | compte `4` suspendu par l'administrateur → HTTP 200 |
| 22:20:59 | Contenir (vérification) | jeton déjà émis de ce compte → HTTP 401 (attendu 401 : le compte est relu à chaque requête) |
| 22:20:59 | Éradiquer | cause déjà corrigée (commit `fix(security): F2`) : la propriétaire lit son dossier → 200, un autre compte → 404. Pas de nouveau correctif |
| 22:20:59 | Rétablir | aucun service à rétablir ; compte de test laissé suspendu (un compte légitime serait réactivé, `/enable`, après échange avec son titulaire) |

## Bilan

- **Gravité retenue : SEV-3.** Les phases s'enchaînent en quelques secondes parce que l'exercice est scripté ;
  en conditions réelles, le délai dépend de la personne qui surveille Grafana (aucune notification ne part).
- Les preuves (`evidence/`) ne contiennent ni mot de passe, ni jeton, ni adresse e-mail, ni diagnostic.
- Le confinement est **immédiat** : l'API relit le compte à chaque requête, un jeton déjà émis ne survit pas à la suspension.

## Retour d'expérience

- La règle a vu l'attaque dès le 5e refus, avec l'identifiant de l'utilisateur dans l'alerte.
- À ajouter : une notification (Alertmanager vers e-mail ou Slack) ; aujourd'hui l'alerte n'est visible que dans Grafana.
- À ajouter : une limitation de débit sur `/api/records/{id}` pour ralentir l'énumération avant même la détection.
