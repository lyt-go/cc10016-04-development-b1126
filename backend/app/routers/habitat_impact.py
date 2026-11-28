"""片区影响判定 API：调查核定、威胁评估复核签发、复查待办派工。"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services.habitat_impact import habitat_impact_service

router = APIRouter(prefix="/api/habitat-impact", tags=["片区影响判定"])


class DeterminationPayload(BaseModel):
    survey_id: int
    coverage: list[str] | None = None
    expanded_coverage: list[str] | None = None
    expanded_area: bool = False
    expanded_area_confirmed: bool = False
    original_boundary: str = ""
    expanded_basis: str = ""
    distance_m: float | None = None
    distance: Any | None = None
    disturbance: Any | None = None
    trial: bool | None = None
    formal: bool = False
    actor: str = ""
    notes: str = ""
    policy_id: int | None = None
    assessment_id: int | None = None


class PolicyActivationPayload(BaseModel):
    regime: str | None = None
    policy_id: int | None = None
    threshold_m: float | None = None
    effective_from: str | None = None
    zone: str = "*"
    actor: str = ""


class SubmitPayload(BaseModel):
    assessment_id: int | None = None
    actor: str = ""
    notes: str = ""


class IssuePayload(BaseModel):
    issued_by: str = ""
    handling: str | None = Field(default=None, description="continue=继续旧案，supplement=安排扩大区补勘")
    force: bool = False


class RedeterminePayload(BaseModel):
    policy_id: int | None = None
    actor: str = ""
    notes: str = ""


class ClaimPayload(BaseModel):
    assignee: str
    zones: list[str] | None = None


class SupplementPayload(BaseModel):
    assignee: str | None = None
    notes: str = ""


def _fail(error: ValueError) -> HTTPException:
    return HTTPException(status_code=400, detail=str(error))


@router.get("/policies")
def list_policies() -> dict[str, Any]:
    return habitat_impact_service.list_policies()


@router.post("/policies/activate")
def activate_policy(payload: PolicyActivationPayload) -> dict[str, Any]:
    try:
        policy = habitat_impact_service.activate_policy(
            regime=payload.regime,
            policy_id=payload.policy_id,
            threshold_m=payload.threshold_m,
            effective_from=payload.effective_from,
            zone=payload.zone,
            actor=payload.actor,
        )
    except ValueError as error:
        raise _fail(error) from error
    return {"ok": True, "message": f"已切换到{policy['regime']}保护阈值 {policy['threshold_m']:g} 米", "policy": policy}


@router.get("/determinations")
def list_determinations(
    survey_id: int | None = Query(default=None),
    zone: str | None = Query(default=None),
    status: str | None = Query(default=None),
    assessment_id: int | None = Query(default=None),
) -> dict[str, Any]:
    items = habitat_impact_service.list_determinations(
        survey_id=survey_id, zone=zone, status=status, assessment_id=assessment_id)
    return {"items": items, "total": len(items)}


@router.post("/determinations")
def create_determination(payload: DeterminationPayload) -> dict[str, Any]:
    try:
        determination = habitat_impact_service.create_determination(
            payload.survey_id,
            coverage=payload.coverage,
            expanded_coverage=payload.expanded_coverage,
            expanded_area=payload.expanded_area,
            expanded_area_confirmed=payload.expanded_area_confirmed,
            original_boundary=payload.original_boundary,
            expanded_basis=payload.expanded_basis,
            distance_m=payload.distance_m,
            distance=payload.distance,
            disturbance=payload.disturbance,
            trial=payload.trial,
            formal=payload.formal,
            actor=payload.actor,
            notes=payload.notes,
            policy_id=payload.policy_id,
            assessment_id=payload.assessment_id,
        )
    except ValueError as error:
        raise _fail(error) from error
    return {"ok": True, "message": f"片区影响判定已建立：{determination['result']}", "determination": determination}


@router.get("/determinations/{determination_id}")
def get_determination(determination_id: int) -> dict[str, Any]:
    try:
        return habitat_impact_service.get_determination(determination_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@router.post("/determinations/{determination_id}/submit")
def submit_determination(determination_id: int, payload: SubmitPayload) -> dict[str, Any]:
    try:
        return habitat_impact_service.submit_determination(
            determination_id,
            assessment_id=payload.assessment_id,
            actor=payload.actor,
            notes=payload.notes,
        )
    except ValueError as error:
        raise _fail(error) from error


@router.post("/determinations/{determination_id}/redetermine")
def redetermine(determination_id: int, payload: RedeterminePayload) -> dict[str, Any]:
    try:
        determination = habitat_impact_service.redetermine(
            determination_id, policy_id=payload.policy_id, actor=payload.actor, notes=payload.notes)
    except ValueError as error:
        raise _fail(error) from error
    return {"ok": True, "message": "已按当前保护阈值重新判定", "determination": determination}


@router.get("/assessments/{assessment_id}/verification")
def verify_assessment(assessment_id: int) -> dict[str, Any]:
    try:
        return habitat_impact_service.verify_assessment(assessment_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@router.post("/assessments/{assessment_id}/issue")
def issue_assessment(assessment_id: int, payload: IssuePayload) -> dict[str, Any]:
    try:
        return habitat_impact_service.issue_assessment(
            assessment_id,
            issued_by=payload.issued_by,
            handling=payload.handling,
            force=payload.force,
        )
    except ValueError as error:
        raise _fail(error) from error


@router.get("/assessments/{assessment_id}/receipt")
def get_assessment_receipt(assessment_id: int) -> dict[str, Any]:
    try:
        receipt = habitat_impact_service.receipt_for_assessment(assessment_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return receipt


@router.get("/receipts")
def list_receipts(assessment_id: int | None = Query(default=None)) -> dict[str, Any]:
    items = habitat_impact_service.list_receipts(assessment_id=assessment_id)
    return {"items": items, "total": len(items)}


@router.get("/receipts/{receipt_id}")
def get_receipt(receipt_id: int) -> dict[str, Any]:
    try:
        payload = habitat_impact_service.get_receipt(receipt_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    # 回执本身字段与核定快照平铺，另外附关联对象，便于签发员和调查组各取所需。
    result = dict(payload["receipt"])
    result["receipt"] = payload["receipt"]
    result["determination"] = payload["determination"]
    result["assessment"] = payload["assessment"]
    return result


@router.get("/rechecks")
def list_rechecks(
    zone: str | None = Query(default=None),
    status: str | None = Query(default=None),
    assignee: str | None = Query(default=None),
    receipt_id: int | None = Query(default=None),
    assessment_id: int | None = Query(default=None),
) -> dict[str, Any]:
    items = habitat_impact_service.list_rechecks(
        zone=zone, status=status, assignee=assignee,
        receipt_id=receipt_id, assessment_id=assessment_id)
    return {"items": items, "total": len(items)}


@router.get("/rechecks/{recheck_id}")
def get_recheck(recheck_id: int) -> dict[str, Any]:
    try:
        return habitat_impact_service.get_recheck(recheck_id)
    except ValueError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@router.post("/rechecks/{recheck_id}/claim")
def claim_recheck(recheck_id: int, payload: ClaimPayload) -> dict[str, Any]:
    try:
        return habitat_impact_service.claim_recheck(
            recheck_id, assignee=payload.assignee, zones=payload.zones)
    except ValueError as error:
        raise _fail(error) from error


@router.post("/rechecks/{recheck_id}/supplement")
def start_supplement(recheck_id: int, payload: SupplementPayload) -> dict[str, Any]:
    try:
        return habitat_impact_service.start_supplement(
            recheck_id, assignee=payload.assignee, notes=payload.notes)
    except ValueError as error:
        raise _fail(error) from error


@router.get("/zones/{zone}/rechecks")
def get_zone_rechecks(zone: str) -> dict[str, Any]:
    return habitat_impact_service.zone_rechecks(zone)


@router.get("/surveys/{survey_id}/rechecks")
def get_survey_rechecks(survey_id: int) -> dict[str, Any]:
    items = habitat_impact_service.survey_rechecks(survey_id)
    return {"survey_id": survey_id, "items": items, "total": len(items)}
