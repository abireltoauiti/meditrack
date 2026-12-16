"""Dossiers médicaux."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import insert, select

from .. import db
from ..observability import security_event
from ..security import current_user, require_role

router = APIRouter(prefix="/api/records", tags=["records"])


class RecordIn(BaseModel):
    patient_id: int
    diagnosis: str = Field(min_length=1, max_length=300)
    notes: str = Field(default="", max_length=5000)


@router.get("")
def list_records(user: dict = Depends(current_user)):
    """Le patient voit ses dossiers ; le médecin, ceux qu'il a rédigés."""
    query = select(db.records)
    if user["role"] == "patient":
        query = query.where(db.records.c.patient_id == user["id"])
    elif user["role"] == "doctor":
        query = query.where(db.records.c.doctor_id == user["id"])
    else:
        query = query.where(db.records.c.id == -1)  # l'admin gère les comptes, pas la santé
    with db.get_engine().connect() as conn:
        return [dict(r) for r in conn.execute(query.order_by(db.records.c.id)).mappings()]


def can_read(user: dict, record: dict) -> bool:
    """Règle d'accès aux données de santé, appliquée côté serveur (F2).

    Patient : ses propres dossiers. Médecin : les dossiers qu'il a rédigés.
    Administrateur : aucun, il gère les comptes, pas les soins (moindre privilège).
    """
    if user["role"] == "patient":
        return record["patient_id"] == user["id"]
    if user["role"] == "doctor":
        return record["doctor_id"] == user["id"]
    return False


@router.get("/{record_id}")
def get_record(record_id: int, user: dict = Depends(current_user)):
    with db.get_engine().connect() as conn:
        record = conn.execute(
            select(db.records).where(db.records.c.id == record_id)
        ).mappings().first()
    # Même réponse 404 que le dossier existe ou non : on ne révèle pas quels identifiants existent.
    if record is None or not can_read(user, record):
        # Journalisé aussi quand le dossier n'existe pas : une énumération essaie surtout ceux-là.
        security_event("security.access_denied", resource="medical_record",
                       resource_id=record_id, role=user["role"], exists=record is not None)
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dossier introuvable")
    return dict(record)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_record(body: RecordIn, user: dict = Depends(require_role("doctor"))):
    with db.get_engine().begin() as conn:
        patient = conn.execute(
            select(db.users.c.id).where(
                db.users.c.id == body.patient_id, db.users.c.role == "patient"
            )
        ).first()
        if patient is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient introuvable")
        new_id = conn.execute(
            insert(db.records).values(
                patient_id=body.patient_id,
                doctor_id=user["id"],
                diagnosis=body.diagnosis,
                notes=body.notes,
                created_at=db.now(),
            )
        ).inserted_primary_key[0]
    return {"id": new_id}
