"""Inscription, connexion, profil."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from .. import db
from ..observability import account_ref, security_event
from ..security import create_token, current_user, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterIn(BaseModel):
    # F3 corrigée : aucun champ en trop accepté, en particulier pas de « role ».
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=2, max_length=120)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterIn):
    values = {
        "email": body.email.lower(),
        "password_hash": hash_password(body.password),
        "full_name": body.full_name,
        "role": "patient",  # l'inscription publique ne crée que des patients
        "disabled": False,
        "created_at": db.now(),
    }
    try:
        with db.get_engine().begin() as conn:
            new_id = conn.execute(insert(db.users).values(**values)).inserted_primary_key[0]
    except IntegrityError:
        security_event("security.register_conflict", account_ref=account_ref(body.email))
        raise HTTPException(status.HTTP_409_CONFLICT, "Adresse déjà utilisée")
    return {"id": new_id, "email": values["email"], "role": values["role"]}


@router.post("/login")
def login(body: LoginIn):
    with db.get_engine().connect() as conn:
        user = conn.execute(
            select(db.users).where(db.users.c.email == body.email.lower())
        ).mappings().first()
    if user is None or not verify_password(body.password, user["password_hash"]) or user["disabled"]:
        security_event("security.auth_failed", account_ref=account_ref(body.email),
                       known_account=user is not None)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Identifiants invalides")
    return {
        "access_token": create_token(user["id"], user["role"]),
        "token_type": "bearer",
        "role": user["role"],
    }


@router.get("/me")
def me(user: dict = Depends(current_user)):
    return user
