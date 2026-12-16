"""Mots de passe (bcrypt) et jetons d'accès (JWT)."""
from datetime import timedelta

import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import select

from . import config, db
from .observability import security_event, set_user

bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def create_token(user_id: int, role: str) -> str:
    payload = {
        "sub": str(user_id),
        "role": role,
        "exp": db.now() + timedelta(minutes=config.JWT_EXPIRY_MINUTES),
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    # Liste blanche d'un seul algorithme (pas de « none », pas de confusion HS/RS) et champs exigés.
    return jwt.decode(
        token,
        config.JWT_SECRET,
        algorithms=[config.JWT_ALGORITHM],
        options={"require": ["exp", "sub"]},
    )


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentification requise")
    try:
        payload = decode_token(creds.credentials)
    except jwt.PyJWTError as exc:
        security_event("security.invalid_token", reason=type(exc).__name__)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide")
    with db.get_engine().connect() as conn:
        row = conn.execute(
            select(db.users.c.id, db.users.c.email, db.users.c.full_name, db.users.c.role)
            .where(db.users.c.id == int(payload["sub"]), db.users.c.disabled.is_(False))
        ).mappings().first()
    # Le compte est relu à chaque requête : une suspension invalide immédiatement les jetons déjà émis.
    if row is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Utilisateur inconnu ou suspendu")
    set_user(row["id"])
    return dict(row)


def require_role(*roles: str):
    def checker(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            security_event("security.role_denied", role=user["role"], required=list(roles))
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Rôle insuffisant")
        return user

    return checker
