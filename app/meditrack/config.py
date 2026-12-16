"""Configuration de MediTrack.

F4 corrigée : AUCUN secret n'a de valeur par défaut. Les secrets sont fournis à l'exécution par des
variables d'environnement (Secret Kubernetes en déploiement, générés par deploy/scripts/deploy.sh).
L'application refuse de démarrer s'ils manquent : mieux vaut un échec visible qu'un secret connu.
"""
import os


class ConfigError(RuntimeError):
    pass


def _required(name: str, min_length: int = 1) -> str:
    value = os.getenv(name, "")
    if len(value) < min_length:
        raise ConfigError(f"variable d'environnement {name} absente ou trop courte (min. {min_length})")
    return value


# Base de données (PostgreSQL en production, SQLite pour les tests)
DATABASE_URL = _required("DATABASE_URL")

# Clé de signature des jetons JWT : au moins 32 caractères (256 bits pour HS256).
JWT_SECRET = _required("JWT_SECRET", 32)
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = int(os.getenv("JWT_EXPIRY_MINUTES", "30"))

# Compte administrateur créé au démarrage s'il n'existe pas (valeurs venues d'un Secret).
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

# F6 : jamais de mode debug (trace et SQL renvoyés au client).
DEBUG = False

# Documentation interactive (/docs, /openapi.json) : uniquement pour le scan DAST dans la CI.
EXPOSE_OPENAPI = os.getenv("EXPOSE_OPENAPI", "false").lower() == "true"
