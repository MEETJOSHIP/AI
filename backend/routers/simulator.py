from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend import models, schemas, simulation
from backend.auth import get_current_user
from backend.database import get_db

router = APIRouter(prefix="/api/simulator", tags=["simulator"])


@router.get("/scenarios")
def list_scenarios(current_user: models.User = Depends(get_current_user)):
    return simulation.list_scenarios()


@router.post("/run")
def run_simulation(
    payload: schemas.SimulationRequest,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    if payload.scenario not in simulation.SCENARIOS:
        raise HTTPException(status_code=404, detail="Unknown scenario")

    result = simulation.run_scenario(payload.scenario)
    result["incident_id"] = None

    # Optionally record the exercise as a real incident when it was not contained
    if payload.create_incident and result["verdict"] != "contained":
        missed = [s for s in result["steps"] if s["reached"] and not s["detected"]]
        lines = [f"Attack simulation '{result['scenario']['name']}' ended with verdict: {result['verdict']}.",
                 f"Detection rate: {result['detection_rate']}%."]
        lines += [f"Undetected: {s['technique']} {s['action']}" for s in missed]
        incident = models.Incident(
            title=f"[Simulation] {result['scenario']['name']} not contained",
            description="\n".join(lines),
            severity=models.Severity(result["scenario"]["severity"]),
            assigned_to=current_user.id,
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        result["incident_id"] = str(incident.id)

    return result
