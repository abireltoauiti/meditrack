"""Recherche de patients (médecins et administrateurs)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import text

from .. import db
from ..security import require_role

router = APIRouter(prefix="/api/patients", tags=["patients"])


@router.get("/search")
def search(q: str = Query("", max_length=100), user: dict = Depends(require_role("doctor", "admin"))):
    sql = (
        "SELECT id, full_name, email FROM users "
        f"WHERE role = 'patient' AND lower(full_name) LIKE lower('%{q}%') "
        "ORDER BY full_name"
    )
    with db.get_engine().connect() as conn:
        return [dict(r) for r in conn.execute(text(sql)).mappings()]
