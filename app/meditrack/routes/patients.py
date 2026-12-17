"""Recherche de patients (médecins et administrateurs)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from .. import db
from ..security import require_role

router = APIRouter(prefix="/api/patients", tags=["patients"])


def _like_pattern(term: str) -> str:
    """Échappe les jokers LIKE pour que « % » et « _ » soient cherchés littéralement."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped.lower()}%"


@router.get("/search")
def search(q: str = Query("", max_length=100), user: dict = Depends(require_role("doctor", "admin"))):
    # F1 corrigée : la valeur est un paramètre lié, jamais du texte SQL.
    query = (
        select(db.users.c.id, db.users.c.full_name, db.users.c.email)
        .where(db.users.c.role == "patient")
        .where(func.lower(db.users.c.full_name).like(_like_pattern(q), escape="\\"))
        .order_by(db.users.c.full_name)
        .limit(50)
    )
    with db.get_engine().connect() as conn:
        return [dict(r) for r in conn.execute(query).mappings()]
