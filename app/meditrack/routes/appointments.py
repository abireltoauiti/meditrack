"""Rendez-vous et annuaire des médecins."""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import insert, select

from .. import db
from ..security import current_user, require_role

router = APIRouter(prefix="/api", tags=["appointments"])


class AppointmentIn(BaseModel):
    doctor_id: int
    starts_at: datetime
    reason: str = Field(min_length=1, max_length=500)


@router.get("/doctors")
def list_doctors(user: dict = Depends(current_user)):
    with db.get_engine().connect() as conn:
        rows = conn.execute(
            select(db.users.c.id, db.users.c.full_name)
            .where(db.users.c.role == "doctor")
            .order_by(db.users.c.full_name)
        ).mappings()
        return [dict(r) for r in rows]


@router.get("/appointments")
def list_appointments(user: dict = Depends(current_user)):
    query = select(db.appointments)
    if user["role"] == "patient":
        query = query.where(db.appointments.c.patient_id == user["id"])
    elif user["role"] == "doctor":
        query = query.where(db.appointments.c.doctor_id == user["id"])
    with db.get_engine().connect() as conn:
        return [dict(r) for r in conn.execute(query.order_by(db.appointments.c.starts_at)).mappings()]


@router.post("/appointments", status_code=status.HTTP_201_CREATED)
def book(body: AppointmentIn, user: dict = Depends(require_role("patient"))):
    with db.get_engine().begin() as conn:
        doctor = conn.execute(
            select(db.users.c.id).where(
                db.users.c.id == body.doctor_id, db.users.c.role == "doctor"
            )
        ).first()
        if doctor is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Médecin introuvable")
        new_id = conn.execute(
            insert(db.appointments).values(
                patient_id=user["id"],
                doctor_id=body.doctor_id,
                starts_at=body.starts_at,
                reason=body.reason,
                status="booked",
            )
        ).inserted_primary_key[0]
    return {"id": new_id}
