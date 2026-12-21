"""Read-only module endpoints. Data comes from backend.simulation (clearly marked `simulated: true`)."""
from fastapi import APIRouter, Depends

from backend import models, simulation
from backend.auth import get_current_user

router = APIRouter(prefix="/api", tags=["modules"])


def _simulated(data: dict) -> dict:
    return {"simulated": True, **data}


@router.get("/dashboard/overview")
def dashboard_overview(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.dashboard_overview())


@router.get("/soc/overview")
def soc_overview(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.soc_overview())


@router.get("/noc/overview")
def noc_overview(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.noc_overview())


@router.get("/cloud/overview")
def cloud_overview(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.cloud_overview())


@router.get("/devsecops/overview")
def devsecops_overview(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.devsecops_overview())


@router.get("/twin/topology")
def twin_topology(current_user: models.User = Depends(get_current_user)):
    return _simulated(simulation.twin_topology())
