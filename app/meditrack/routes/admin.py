"""Administration des comptes (rôle admin)."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from .. import db
from ..observability import security_event
from ..security import hash_password, require_role

router = APIRouter(prefix="/api/admin", tags=["admin"])


class StaffIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(min_length=2, max_length=120)
    role: str = Field(pattern=r"^(doctor|admin)$")


@router.get("/users")
def list_users(user: dict = Depends(require_role("admin"))):
    with db.get_engine().connect() as conn:
        rows = conn.execute(
            select(db.users.c.id, db.users.c.email, db.users.c.full_name, db.users.c.role,
                   db.users.c.disabled)
            .order_by(db.users.c.id)
        ).mappings()
        return [dict(r) for r in rows]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_staff(body: StaffIn, user: dict = Depends(require_role("admin"))):
    try:
        with db.get_engine().begin() as conn:
            new_id = conn.execute(
                insert(db.users).values(
                    email=body.email.lower(),
                    password_hash=hash_password(body.password),
                    full_name=body.full_name,
                    role=body.role,
                    disabled=False,
                    created_at=db.now(),
                )
            ).inserted_primary_key[0]
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Adresse déjà utilisée")
    return {"id": new_id, "role": body.role}


@router.post("/users/{user_id}/disable")
def disable_user(user_id: int, user: dict = Depends(require_role("admin"))):
    """Confinement : suspend un compte. Ses jetons déjà émis sont refusés dès la requête suivante."""
    if user_id == user["id"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Impossible de suspendre son propre compte")
    with db.get_engine().begin() as conn:
        done = conn.execute(update(db.users).where(db.users.c.id == user_id).values(disabled=True)).rowcount
    if not done:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Compte introuvable")
    security_event("security.account_disabled", target_user_id=user_id)
    return {"id": user_id, "disabled": True}


@router.post("/users/{user_id}/enable")
def enable_user(user_id: int, user: dict = Depends(require_role("admin"))):
    with db.get_engine().begin() as conn:
        done = conn.execute(update(db.users).where(db.users.c.id == user_id).values(disabled=False)).rowcount
    if not done:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Compte introuvable")
    security_event("security.account_enabled", target_user_id=user_id)
    return {"id": user_id, "disabled": False}
