"""Configuration de MediTrack.

Les valeurs viennent des variables d'environnement. Pour simplifier le développement local,
des valeurs par défaut sont prévues.
"""
import os

# Base de données (PostgreSQL en production, SQLite possible pour les tests)
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://meditrack:***REMOVED***@postgres:5432/meditrack",
)

# Clé de signature des jetons JWT
JWT_SECRET = os.getenv("JWT_SECRET", "***REMOVED***")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = int(os.getenv("JWT_EXPIRY_MINUTES", "60"))

# Compte administrateur créé au démarrage s'il n'existe pas
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

# F6 corrigée : jamais de mode debug (trace et SQL renvoyés au client).
DEBUG = False

# Documentation interactive (/docs, /openapi.json) : uniquement pour le scan DAST dans la CI.
EXPOSE_OPENAPI = os.getenv("EXPOSE_OPENAPI", "false").lower() == "true"
