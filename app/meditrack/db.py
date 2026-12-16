"""Accès à la base de données (SQLAlchemy Core, sans ORM)."""
import time
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
)
from sqlalchemy.exc import OperationalError

from . import config

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("email", String(254), unique=True, nullable=False),
    Column("password_hash", String(100), nullable=False),
    Column("full_name", String(120), nullable=False),
    Column("role", String(20), nullable=False),  # patient | doctor | admin
    # Confinement (plan de réponse à incident) : un compte suspendu est refusé dès la requête suivante.
    Column("disabled", Boolean, nullable=False, default=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

appointments = Table(
    "appointments",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("patient_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("doctor_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("starts_at", DateTime(timezone=True), nullable=False),
    Column("reason", String(500), nullable=False),
    Column("status", String(20), nullable=False),
)

# Dossiers médicaux : données de santé, les plus sensibles de l'application.
records = Table(
    "medical_records",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("patient_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("doctor_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("diagnosis", String(300), nullable=False),
    Column("notes", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

_engine = None


def get_engine():
    global _engine
    if _engine is None:
        _engine = create_engine(config.DATABASE_URL, pool_pre_ping=True)
    return _engine


def set_engine(engine):
    """Utilisé par les tests pour brancher une base SQLite."""
    global _engine
    _engine = engine


def init_db(attempts: int = 30, delay: float = 2.0):
    """Crée les tables. Au démarrage du cluster, PostgreSQL peut être prêt après l'API : on réessaie."""
    for attempt in range(1, attempts + 1):
        try:
            metadata.create_all(get_engine())
            return
        except OperationalError:
            if attempt == attempts:
                raise
            time.sleep(delay)


def now():
    return datetime.now(timezone.utc)
