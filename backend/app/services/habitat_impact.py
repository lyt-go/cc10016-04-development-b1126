"""片区影响判定：按水源距离与保护阈值核定栖息地调查，并把签发结果同步为复查待办。

业务边界（与栖息地调查、威胁评估两个模块协作）：

1. 片区影响判定是“调查 -> 威胁评估”之间的一次核定。它冻结本次核定使用的
   保护阈值版本、实测水源距离和覆盖片区；后续签发只能引用同一份核定。
2. 尚在调查（调查中/需复查）的记录只能“试算”，不能提交正式判定；
   只有“已报告”的调查才能把超出保护阈值的发现提交威胁评估。
3. 距离缺测时结果为“缺测待核”，绝不按 0 米落入保护范围，也不能提交/签发。
4. 保护阈值分常规与雨季两套；切换阈值后，新进调查和尚未签发的在途评估
   都要按当前（雨季）阈值重新判定。已签发的旧评估按签发回执里的阈值快照回查。
5. 雨季扩大区若尚无现场确认，签发回执要区分“已确认片区”和“待补勘片区”，
   签发员可继续旧案，也可安排扩大区补勘；复查待办必须可用于派工。
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import date, datetime
from typing import Any, Iterable

from app.store import store

POLICY_TABLE = "habitat_threshold_policy"
IMPACT_TABLE = "habitat_impact"
RECEIPT_TABLE = "habitat_receipt"
RECHECK_TABLE = "habitat_recheck"
SURVEY_MODULE = "habitat_survey"
ASSESSMENT_MODULE = "threat_assessment"

DISTANCE_MISSING_TOKENS = {
    "", "-", "—", "--", "?", "？", "无", "未测", "未测量", "缺测", "缺失", "不详",
    "未知", "待测", "待核", "n/a", "na", "null", "none",
}
DEFAULT_POLICIES: list[dict[str, Any]] = [
    {
        "id": 1,
        "regime": "常规",
        "threshold_m": 300.0,
        "effective_from": "2026-01-01",
        "zone": "*",
        "active": True,
        "label": "常规保护阈值",
        "activated_at": "2026-01-01T00:00:00",
        "activated_by": "制度基线",
    },
    {
        "id": 2,
        "regime": "雨季",
        "threshold_m": 500.0,
        "effective_from": "2026-06-01",
        "zone": "*",
        "active": False,
        "label": "雨季保护阈值",
        "activated_at": None,
        "activated_by": None,
    },
]


def _now() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


def _today() -> str:
    return date.today().isoformat()


def _as_date(value: Any) -> date | None:
    text = str(value or "").strip()
    match = re.search(r"(\d{4})[-/年](\d{1,2})[-/月](\d{1,2})", text)
    if match:
        try:
            return date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            return None
    if len(text) >= 10:
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None
    return None


def parse_distance(value: Any) -> float | None:
    """把各式水源距离解析为米；缺测返回 None，绝不把缺测当成 0 米。

    只接受纯数值或带明确单位的写法，避免把“调查样例2”之类的说明文字误读成 2 米。
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if number >= 0 else None
    text = str(value).strip()
    if text.casefold() in DISTANCE_MISSING_TOKENS:
        return None
    unit_match = re.search(
        r"(\d+(?:\.\d+)?)\s*(公里|千米|km|米|m|厘米|cm)",
        text,
        flags=re.IGNORECASE,
    )
    if unit_match:
        number = float(unit_match.group(1))
        unit = unit_match.group(2).casefold()
        if unit in ("公里", "千米", "km"):
            number *= 1000.0
        elif unit in ("厘米", "cm"):
            number /= 100.0
        return number if number >= 0 else None
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return float(text)
    return None


def _fmt_m(value: float | None) -> str:
    if value is None:
        return "缺测"
    return str(int(value)) if float(value).is_integer() else f"{value:g}"


DISTURBANCE_LEVELS = ("强", "中", "弱", "未知")


def parse_disturbance(value: Any) -> str:
    """把人为干扰描述归一为 强/中/弱/未知，用于复查分级。"""
    text = str(value or "").strip()
    if not text:
        return "未知"
    if any(token in text for token in ("极强", "严重", "强烈", "强", "高", "重度")):
        return "强"
    if any(token in text for token in ("中度", "中等", "中", "一般")):
        return "中"
    if any(token in text for token in ("轻微", "弱", "低", "无", "较少")):
        return "弱"
    return "未知"


def disturbance_priority(level: str, impacted: bool) -> str:
    """复查分级规则：水源距离与人为干扰共同决定派工优先级。"""
    if impacted:
        return {"强": "高", "中": "中", "弱": "低"}.get(level, "中")
    return {"强": "中", "中": "低", "弱": "低"}.get(level, "低")


def _dedupe(values: Iterable[Any]) -> list[str]:
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in result:
            result.append(text)
    return result


def _distance_from_assessment(assessment: dict[str, Any]) -> float | None:
    for key in ("实测距离", "水源距离", "距水源距离"):
        if key in assessment:
            parsed = parse_distance(assessment.get(key))
            if parsed is not None:
                return parsed
    # 文本影响范围里若写明了“距水源 420 米”，作为旧评估的兼容线索。
    text = str(assessment.get("影响范围", ""))
    match = re.search(r"(\d+(?:\.\d+)?)\s*(?:米|m\b)", text)
    return float(match.group(1)) if match else None


class HabitatImpactService:
    """片区影响判定、签发回执和复查待办的唯一业务入口。"""

    parse_distance = staticmethod(parse_distance)

    # ---------- 阈值策略 ----------

    def _ensure_policies(self) -> list[dict[str, Any]]:
        rows = store.rows(POLICY_TABLE)
        if not rows:
            rows.extend(copy.deepcopy(DEFAULT_POLICIES))
        return rows

    def list_policies(self) -> dict[str, Any]:
        rows = self._ensure_policies()
        active = self.active_policy()
        return {
            "policies": copy.deepcopy(sorted(rows, key=lambda row: (row["effective_from"], row["id"]))),
            "active": copy.deepcopy(active),
        }

    def _zone_policies(self, zone: str | None = None) -> list[dict[str, Any]]:
        rows = self._ensure_policies()
        if zone and zone != "*":
            scoped = [row for row in rows if row.get("zone") == zone]
            if scoped:
                return scoped
        return [row for row in rows if row.get("zone", "*") == "*"]

    def active_policy(self, zone: str | None = None) -> dict[str, Any]:
        rows = self._zone_policies(zone)
        actives = [row for row in rows if row.get("active")]
        if actives:
            return copy.deepcopy(max(actives, key=lambda row: (row["effective_from"], row["id"])))
        return copy.deepcopy(max(rows, key=lambda row: (row["effective_from"], row["id"])))

    def policy_at(self, when: Any, zone: str | None = None) -> dict[str, Any]:
        """按日期找当时适用的阈值；用于已签发评估按原签发时阈值回查。

        以 effective_from 为主：历史回查要还原“当时生效的制度版本”，
        不能因为今天有人手动启用某套策略就改写过去的核定依据。
        """
        when_date = _as_date(when) or date.today()
        rows = self._zone_policies(zone)
        eligible = [
            row for row in rows
            if (_as_date(row.get("effective_from")) or date.min) <= when_date
        ]
        if eligible:
            return copy.deepcopy(
                max(eligible, key=lambda row: (row["effective_from"], row["id"]))
            )
        return copy.deepcopy(min(rows, key=lambda row: (row["effective_from"], row["id"])))

    def activate_policy(
        self,
        *,
        regime: str | None = None,
        policy_id: int | None = None,
        threshold_m: float | None = None,
        effective_from: str | None = None,
        zone: str = "*",
        actor: str = "",
    ) -> dict[str, Any]:
        rows = self._ensure_policies()
        policy = None
        if policy_id is not None:
            policy = next((row for row in rows if int(row.get("id", 0)) == int(policy_id)), None)
        if policy is None and regime:
            policy = next(
                (row for row in rows if row.get("regime") == regime and row.get("zone", "*") == zone),
                None,
            )
        if policy is None:
            if not regime:
                raise ValueError("切换阈值需要提供 regime 或 policy_id")
            policy = {
                "id": store.next_id(POLICY_TABLE),
                "regime": regime,
                "threshold_m": float(threshold_m if threshold_m is not None else 500.0),
                "effective_from": effective_from or _today(),
                "zone": zone,
                "active": False,
                "label": f"{regime}保护阈值",
            }
            rows.append(policy)
        if threshold_m is not None:
            policy["threshold_m"] = float(threshold_m)
        if effective_from:
            policy["effective_from"] = effective_from
        for row in rows:
            if row.get("zone", "*") == policy.get("zone", "*"):
                row["active"] = False
        policy["active"] = True
        policy["activated_at"] = _now()
        policy["activated_by"] = actor
        return copy.deepcopy(policy)

    # ---------- 调查与距离 ----------

    def _survey(self, survey_id: int) -> dict[str, Any]:
        survey = store.find(SURVEY_MODULE, int(survey_id))
        if survey is None:
            raise ValueError(f"栖息地调查 {survey_id} 不存在或已归档")
        return survey

    def _coverage(
        self,
        zone: str,
        coverage: Iterable[Any] | None,
        expanded_coverage: Iterable[Any] | None,
        expanded_area: bool,
    ) -> tuple[list[str], list[str], list[str]]:
        base = _dedupe(coverage or [zone]) or [zone]
        expanded = _dedupe(expanded_coverage or [])
        if expanded_area and not expanded:
            expanded = [f"{zone}（雨季扩大区）"]
        if not expanded_area:
            expanded = []
        all_coverage = _dedupe([*base, *expanded])
        return base, expanded, all_coverage

    def create_determination(
        self,
        survey_id: int,
        *,
        coverage: Iterable[Any] | None = None,
        expanded_coverage: Iterable[Any] | None = None,
        expanded_area: bool = False,
        expanded_area_confirmed: bool = False,
        original_boundary: str = "",
        expanded_basis: str = "",
        distance_m: float | None = None,
        distance: Any | None = None,
        disturbance: Any | None = None,
        trial: bool | None = None,
        formal: bool = False,
        actor: str = "",
        notes: str = "",
        policy_id: int | None = None,
        assessment_id: int | None = None,
    ) -> dict[str, Any]:
        self._ensure_policies()
        survey = self._survey(survey_id)
        zone = str(survey.get("调查区域", "")).strip() or f"调查{survey_id}"

        raw_distance = distance if distance is not None else survey.get("水源距离")
        if distance_m is not None:
            measured = parse_distance(distance_m)
            raw_distance = distance_m
        else:
            measured = parse_distance(raw_distance)
        missing = measured is None

        disturbance_text = str(disturbance or survey.get("人为干扰", "") or "").strip()
        disturbance_level = parse_disturbance(disturbance_text)

        status = str(survey.get("status", ""))
        if status == "已报告":
            is_trial = bool(trial) if trial is not None else False
            if formal and is_trial:
                raise ValueError("正式判定不能同时标记为试算")
        elif status in ("调查中", "需复查"):
            if formal:
                raise ValueError("只有已报告的调查才能提交正式判定；调查中的记录只能试算")
            is_trial = True
        elif status == "待调查":
            if formal or trial is False:
                raise ValueError(f"调查 {survey_id} 尚未开始，不能提交正式判定；可以先按现有资料试算")
            is_trial = True

        base_coverage, expanded_cov, all_coverage = self._coverage(
            zone, coverage, expanded_coverage, expanded_area
        )
        confirmed_coverage = (
            list(all_coverage) if expanded_area_confirmed else list(base_coverage)
        )
        pending_coverage = [] if expanded_area_confirmed else list(expanded_cov)

        if policy_id is not None:
            rows = self._ensure_policies()
            policy = next((row for row in rows if int(row.get("id", 0)) == int(policy_id)), None)
            if policy is None:
                raise ValueError(f"保护阈值版本 {policy_id} 不存在")
            policy = copy.deepcopy(policy)
        else:
            policy = self.active_policy(zone)
        threshold = float(policy["threshold_m"])

        if missing:
            impacted: bool | None = None
            result = "缺测待核"
        else:
            impacted = measured <= threshold
            result = "超出保护阈值" if impacted else "未超保护阈值"

        if missing:
            impact_scope = f"{zone} 水源距离缺测，按 {_fmt_m(threshold)} 米{policy['regime']}阈值待核（不得按 0 米处理）"
        else:
            relation = "未达" if impacted else "满足"
            impact_scope = (
                f"{zone} 距水源 {_fmt_m(measured)} 米，{relation} {_fmt_m(threshold)} 米"
                f"{policy['regime']}保护阈值"
            )
        if pending_coverage:
            impact_scope += f"；待现场确认片区：{'、'.join(pending_coverage)}"

        rows = store.rows(IMPACT_TABLE)
        determination = {
            "id": store.next_id(IMPACT_TABLE),
            "survey_id": int(survey_id),
            "zone": zone,
            "base_coverage": base_coverage,
            "expanded_coverage": expanded_cov,
            "coverage": all_coverage,
            "confirmed_coverage": confirmed_coverage,
            "pending_coverage": pending_coverage,
            "expanded_area": bool(expanded_area or expanded_cov),
            "expanded_area_confirmed": bool(expanded_area_confirmed),
            "original_boundary": str(original_boundary or ""),
            "expanded_basis": str(expanded_basis or ""),
            "distance_raw": raw_distance,
            "measured_distance_m": measured,
            "distance_missing": missing,
            "disturbance": disturbance_text,
            "disturbance_level": disturbance_level,
            "priority": disturbance_priority(disturbance_level, impacted is True),
            "threshold_m": threshold,
            "threshold_regime": policy["regime"],
            "policy_id": int(policy["id"]),
            "policy_effective_from": policy.get("effective_from"),
            "impacted": impacted,
            "result": result,
            "impact_scope": impact_scope,
            "trial": is_trial,
            "status": "试算" if is_trial else "正式判定",
            "assessment_id": assessment_id,
            "determination_version": 1,
            "replaces": None,
            "superseded_by": None,
            "created_at": _now(),
            "created_by": str(actor or survey.get("调查人", "") or "调查组"),
            "notes": str(notes or ""),
        }
        rows.append(determination)
        if assessment_id is not None:
            self._link_assessment(determination, assessment_id)
        return copy.deepcopy(determination)

    def _link_assessment(self, determination: dict[str, Any], assessment_id: int) -> dict[str, Any]:
        assessment = store.find(ASSESSMENT_MODULE, int(assessment_id))
        if assessment is None:
            raise ValueError(f"威胁评估 {assessment_id} 不存在或已归档")
        if assessment.get("status") == "已签发":
            raise ValueError(f"威胁评估 {assessment_id} 已签发，不能改挂新的判定")
        assessment["impact_determination_id"] = determination["id"]
        assessment["片区影响判定"] = determination["id"]
        assessment["水源片区"] = determination["zone"]
        assessment["覆盖片区"] = list(determination["coverage"])
        assessment["实测距离"] = determination["measured_distance_m"]
        assessment["保护阈值"] = determination["threshold_m"]
        assessment["阈值版本"] = determination["threshold_regime"]
        assessment["引用调查"] = determination["survey_id"]
        assessment["影响范围"] = determination["impact_scope"]
        assessment["pending"] = True
        return assessment

    def redetermine(
        self,
        determination_id: int,
        *,
        policy_id: int | None = None,
        actor: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        old = self._determination(determination_id)
        if old.get("superseded_by"):
            old = self._determination(int(old["superseded_by"]))
        new = self.create_determination(
            int(old["survey_id"]),
            coverage=old.get("base_coverage"),
            expanded_coverage=old.get("expanded_coverage"),
            expanded_area=old.get("expanded_area"),
            expanded_area_confirmed=old.get("expanded_area_confirmed"),
            original_boundary=old.get("original_boundary", ""),
            expanded_basis=old.get("expanded_basis", ""),
            distance_m=old.get("measured_distance_m"),
            disturbance=old.get("disturbance"),
            trial=old.get("trial"),
            actor=actor or old.get("created_by", ""),
            notes=notes or f"按当前保护阈值重新判定（替换判定 #{old['id']}）",
            policy_id=policy_id,
            assessment_id=old.get("assessment_id"),
        )
        new["determination_version"] = int(old.get("determination_version", 1)) + 1
        new["replaces"] = old["id"]
        old["superseded_by"] = new["id"]
        old["status"] = "已替换"
        if old.get("assessment_id"):
            assessment = store.find(ASSESSMENT_MODULE, int(old["assessment_id"]))
            if assessment is not None and assessment.get("status") != "已签发":
                self._link_assessment(new, int(old["assessment_id"]))
        return copy.deepcopy(new)

    def get_determination(self, determination_id: int) -> dict[str, Any]:
        return copy.deepcopy(self._determination(determination_id))

    def _determination(self, determination_id: int) -> dict[str, Any]:
        row = store.find(IMPACT_TABLE, int(determination_id))
        if row is None:
            raise ValueError(f"片区影响判定 {determination_id} 不存在或已归档")
        return row

    def list_determinations(
        self,
        *,
        survey_id: int | None = None,
        zone: str | None = None,
        status: str | None = None,
        assessment_id: int | None = None,
    ) -> list[dict[str, Any]]:
        rows = store.rows(IMPACT_TABLE)
        result = []
        for row in rows:
            if survey_id is not None and int(row.get("survey_id", 0)) != int(survey_id):
                continue
            if zone and zone not in row.get("coverage", []) and row.get("zone") != zone:
                continue
            if status and row.get("status") != status:
                continue
            if assessment_id is not None and int(row.get("assessment_id") or 0) != int(assessment_id):
                continue
            result.append(copy.deepcopy(row))
        return sorted(result, key=lambda row: int(row.get("id", 0)))

    # ---------- 提交威胁评估 ----------

    def submit_determination(
        self,
        determination_id: int,
        *,
        assessment_id: int | None = None,
        actor: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        self._ensure_policies()
        determination = self._determination(determination_id)
        if determination.get("status") == "已替换":
            raise ValueError(
                f"片区影响判定 {determination_id} 已被新版本 #{determination.get('superseded_by')} 替换，"
                "请提交最新判定"
            )
        if determination.get("status") == "已提交" and determination.get("assessment_id"):
            assessment = store.find(ASSESSMENT_MODULE, int(determination["assessment_id"]))
            return {
                "ok": True,
                "message": "该判定已提交威胁评估",
                "determination": copy.deepcopy(determination),
                "assessment": copy.deepcopy(assessment) if assessment else None,
            }

        survey = self._survey(int(determination["survey_id"]))
        if survey.get("status") != "已报告":
            raise ValueError(
                f"调查 {survey['id']} 当前状态为「{survey.get('status')}」，只有已报告的调查才能提交正式判定"
            )
        if determination.get("trial"):
            raise ValueError("试算判定不能提交给威胁评估，请待调查报告后重新正式判定")
        if determination.get("distance_missing"):
            raise ValueError("水源距离缺测，不得按 0 米提交正式评估；请先补测距离")
        if determination.get("impacted") is not True:
            raise ValueError("本次判定未超出保护阈值，无需提交威胁评估")

        active = self.active_policy(determination.get("zone"))
        if int(determination.get("policy_id", 0)) != int(active["id"]) or float(
            determination.get("threshold_m", 0)
        ) != float(active["threshold_m"]):
            determination = self.redetermine(
                int(determination["id"]),
                actor=actor,
                notes=f"提交前按当前{active['regime']}阈值重新判定",
            )

        # 判定若已挂过评估（例如在途评估重新判定），继续沿用同一份评估，避免重复建档。
        target_assessment_id = assessment_id or determination.get("assessment_id")
        if target_assessment_id is not None:
            assessment = self._link_assessment(determination, int(target_assessment_id))
            assessment["pending"] = True
        else:
            rows = store.rows(ASSESSMENT_MODULE)
            assessment = {
                "id": store.next_id(ASSESSMENT_MODULE),
                "评估对象": determination["zone"],
                "威胁类别": "水源距离超保护阈值",
                "威胁程度": "高" if determination["measured_distance_m"] is not None
                and determination["threshold_m"]
                and determination["measured_distance_m"] <= determination["threshold_m"] * 0.6
                else "中",
                "影响范围": determination["impact_scope"],
                "缓解建议": (
                    f"调查 #{determination['survey_id']} 距水源 {_fmt_m(determination['measured_distance_m'])} 米，"
                    f"未达 {_fmt_m(determination['threshold_m'])} 米保护阈值，建议核查人为干扰并安排复查"
                ),
                "评估人": str(actor or "系统"),
                "评估日期": _today(),
                "备注说明": (
                    f"由片区影响判定 #{determination['id']} 提交；调查 #{determination['survey_id']}；"
                    f"阈值版本 {determination['threshold_regime']}"
                ),
                "status": "待评估",
                "pending": True,
                "abnormal": False,
                "impact_determination_id": determination["id"],
                "片区影响判定": determination["id"],
                "水源片区": determination["zone"],
                "覆盖片区": list(determination["coverage"]),
                "实测距离": determination["measured_distance_m"],
                "保护阈值": determination["threshold_m"],
                "阈值版本": determination["threshold_regime"],
                "引用调查": determination["survey_id"],
            }
            rows.append(assessment)
            self._link_assessment(determination, int(assessment["id"]))

        determination["status"] = "已提交"
        determination["assessment_id"] = assessment["id"]
        determination["submitted_at"] = _now()
        determination["submitted_by"] = str(actor or determination.get("created_by", ""))
        if notes:
            determination["notes"] = f"{determination.get('notes', '')} {notes}".strip()
        return {
            "ok": True,
            "message": "片区影响判定已提交威胁评估",
            "determination": copy.deepcopy(determination),
            "assessment": copy.deepcopy(assessment),
        }

    # ---------- 签发前复核 ----------

    def _resolve_assessment_survey(self, assessment: dict[str, Any]) -> dict[str, Any] | None:
        survey_id = assessment.get("引用调查") or assessment.get("survey_id")
        if survey_id is not None:
            survey = store.find(SURVEY_MODULE, int(survey_id))
            if survey is not None:
                return survey
        zone = str(assessment.get("评估对象", "")).strip()
        if not zone:
            return None
        candidates = [
            row for row in store.rows(SURVEY_MODULE)
            if row.get("调查区域") == zone or (zone and zone in str(row.get("调查区域", "")))
        ]
        if not candidates:
            return None
        declared = _distance_from_assessment(assessment)
        if declared is not None:
            same_distance = [
                row for row in candidates if parse_distance(row.get("水源距离")) == declared
            ]
            if same_distance:
                candidates = same_distance
        # 优先已报告调查；同状态取最新记录。
        candidates.sort(key=lambda row: (row.get("status") != "已报告", -int(row.get("id", 0))))
        return candidates[0]

    def _assessment_determination(self, assessment: dict[str, Any]) -> dict[str, Any] | None:
        det_id = assessment.get("impact_determination_id") or assessment.get("片区影响判定")
        if det_id is None:
            return None
        row = store.find(IMPACT_TABLE, int(det_id))
        return row

    def is_habitat_related(self, assessment: dict[str, Any]) -> bool:
        if any(
            key in assessment
            for key in ("impact_determination_id", "片区影响判定", "水源片区", "引用调查", "实测距离", "保护阈值")
        ):
            return True
        return self._resolve_assessment_survey(assessment) is not None

    def verify_assessment(self, assessment_id: int) -> dict[str, Any]:
        self._ensure_policies()
        self.ensure_legacy_receipts()
        assessment = store.find(ASSESSMENT_MODULE, int(assessment_id))
        if assessment is None:
            raise ValueError(f"威胁评估 {assessment_id} 不存在或已归档")
        if assessment.get("status") == "已签发":
            # 已签发评估以回执为准：复核看到的是签发时冻结的阈值/距离/片区，
            # 不拿今天的阈值去改写已签发结论。
            receipt = self._receipt_for_assessment(int(assessment_id))
            return {
                "ok": True,
                "can_issue": False,
                "already_issued": True,
                "frozen": True,
                "legacy": bool(receipt and receipt.get("legacy")),
                "assessment": copy.deepcopy(assessment),
                "receipt": copy.deepcopy(receipt) if receipt else None,
                "threshold_m": receipt.get("threshold_m") if receipt else None,
                "measured_distance_m": receipt.get("measured_distance_m") if receipt else None,
                "coverage": receipt.get("coverage", []) if receipt else [],
                "issues": [],
                "needs_redetermination": False,
                "active_policy": self.active_policy(
                    str(assessment.get("水源片区") or assessment.get("评估对象") or "")
                ),
                "options": [],
            }
        active = self.active_policy(str(assessment.get("水源片区") or assessment.get("评估对象") or ""))
        determination = self._assessment_determination(assessment)
        survey = None
        if determination is not None:
            survey = store.find(SURVEY_MODULE, int(determination["survey_id"]))
        else:
            survey = self._resolve_assessment_survey(assessment)

        issues: list[dict[str, Any]] = []
        needs_redetermination = determination is None
        if determination is not None:
            if determination.get("distance_missing"):
                issues.append({"code": "distance_missing", "message": "实测距离缺测，不能按 0 米签发"})
            if determination.get("trial"):
                issues.append({"code": "trial_only", "message": "试算判定不能签发，需调查报告后转正式判定"})
            if int(determination.get("policy_id", 0)) != int(active["id"]) or float(
                determination.get("threshold_m", 0)
            ) != float(active["threshold_m"]):
                needs_redetermination = True
                issues.append({
                    "code": "threshold_changed",
                    "message": (
                        f"判定使用 {determination.get('threshold_regime')} "
                        f"{_fmt_m(determination.get('threshold_m'))} 米阈值，当前为 "
                        f"{active['regime']} {_fmt_m(active['threshold_m'])} 米，需重新判定"
                    ),
                })

            declared_zone = str(assessment.get("水源片区", "")).strip()
            coverage = determination.get("coverage", [])
            if (
                declared_zone
                and declared_zone != determination.get("zone")
                and declared_zone not in coverage
            ):
                issues.append({
                    "code": "zone_mismatch",
                    "message": f"评估片区「{declared_zone}」不在判定覆盖片区 {'、'.join(coverage)} 内",
                })
            declared_distance = assessment.get("实测距离")
            if declared_distance is not None and determination.get("measured_distance_m") is not None:
                if float(declared_distance) != float(determination["measured_distance_m"]):
                    issues.append({
                        "code": "distance_mismatch",
                        "message": (
                            f"评估记录距离 {_fmt_m(float(declared_distance))} 米与判定实测距离 "
                            f"{_fmt_m(determination['measured_distance_m'])} 米不一致"
                        ),
                    })
        else:
            if survey is None:
                issues.append({
                    "code": "no_survey",
                    "message": "评估未关联任何栖息地调查，无法按水源距离复核",
                })
            else:
                measured = _distance_from_assessment(assessment)
                if measured is None:
                    measured = parse_distance(survey.get("水源距离"))
                if measured is None:
                    issues.append({"code": "distance_missing", "message": "实测距离缺测，不能按 0 米签发"})
                issues.append({
                    "code": "determination_missing",
                    "message": f"尚未建立片区影响判定，签发前将按当前{active['regime']}阈值重新判定",
                })

        planned_expansion = (
            determination.get("pending_coverage")
            if determination is not None
            else _dedupe(assessment.get("计划扩区") or [])
        )
        projected_coverage = (
            determination.get("coverage")
            if determination is not None
            else _dedupe(assessment.get("覆盖片区") or [str(assessment.get("评估对象", ""))])
        )
        blocking = {
            "distance_missing", "trial_only", "zone_mismatch", "distance_mismatch", "no_survey",
        }
        return {
            "ok": not any(item["code"] in blocking for item in issues),
            "can_issue": not any(item["code"] in blocking for item in issues),
            "already_issued": False,
            "legacy": False,
            "assessment_id": int(assessment_id),
            "assessment": copy.deepcopy(assessment),
            "survey_id": int(survey["id"]) if survey else None,
            "determination": copy.deepcopy(determination) if determination else None,
            "active_policy": active,
            "threshold_m": determination.get("threshold_m") if determination else active["threshold_m"],
            "measured_distance_m": (
                determination.get("measured_distance_m") if determination else _distance_from_assessment(assessment)
            ),
            "coverage": projected_coverage,
            "pending_coverage": planned_expansion,
            "needs_redetermination": needs_redetermination,
            "issues": issues,
            "options": (
                ["continue", "supplement"] if planned_expansion else ["continue"]
            ),
        }

    # ---------- 签发与回执 ----------

    def issue_assessment(
        self,
        assessment_id: int,
        *,
        issued_by: str = "",
        handling: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        self._ensure_policies()
        assessment = store.find(ASSESSMENT_MODULE, int(assessment_id))
        if assessment is None:
            raise ValueError(f"威胁评估 {assessment_id} 不存在或已归档")
        if assessment.get("status") == "已签发":
            receipt = self._receipt_for_assessment(int(assessment_id))
            if receipt is not None:
                return {
                    "ok": True,
                    "message": f"威胁评估 {assessment_id} 已签发，沿用原签发回执",
                    "receipt": copy.deepcopy(receipt),
                    "assessment": copy.deepcopy(assessment),
                    "already_issued": True,
                }
            # 历史已签发记录没有回执：按原签发时阈值补一份兼容回执。
            receipt = self._build_legacy_receipt(assessment)
            return {
                "ok": True,
                "message": f"威胁评估 {assessment_id} 已签发，按原签发时阈值补录回执",
                "receipt": copy.deepcopy(receipt),
                "assessment": copy.deepcopy(assessment),
                "already_issued": True,
            }

        determination = self._assessment_determination(assessment)
        survey = None
        if determination is not None:
            survey = store.find(SURVEY_MODULE, int(determination["survey_id"]))
        if survey is None:
            survey = self._resolve_assessment_survey(assessment)
        if survey is None:
            raise ValueError(f"威胁评估 {assessment_id} 未关联栖息地调查，无法按水源距离签发")

        active = self.active_policy(str(survey.get("调查区域", "")))
        if determination is None:
            # 评估若自带原范围/扩区待核依据，补建判定时一并带上，避免丢掉现场资料。
            planned = _dedupe(assessment.get("计划扩区") or [])
            determination = self.create_determination(
                int(survey["id"]),
                coverage=_dedupe(assessment.get("覆盖片区") or [])
                or [str(assessment.get("评估对象") or survey.get("调查区域", ""))],
                expanded_coverage=planned,
                expanded_area=bool(planned),
                expanded_area_confirmed=False,
                original_boundary=str(assessment.get("原范围边界", "")),
                expanded_basis=str(assessment.get("扩区待核依据", "")),
                distance_m=_distance_from_assessment(assessment),
                actor=issued_by,
                notes=f"签发威胁评估 #{assessment_id} 前补建片区影响判定",
                assessment_id=int(assessment_id),
            )
        elif int(determination.get("policy_id", 0)) != int(active["id"]) or float(
            determination.get("threshold_m", 0)
        ) != float(active["threshold_m"]):
            determination = self.redetermine(
                int(determination["id"]),
                actor=issued_by,
                notes=f"签发前按当前{active['regime']}阈值重新判定",
            )

        if determination.get("trial"):
            raise ValueError("试算判定不能签发；请先完成调查并提交正式报告")
        if determination.get("distance_missing"):
            raise ValueError("实测距离缺测，不得按 0 米签发；请先补测")
        if determination.get("impacted") is None:
            raise ValueError("影响结论未核定，不能签发")

        verification = self.verify_assessment(assessment_id)
        if not verification["can_issue"] and not force:
            messages = "；".join(item["message"] for item in verification["issues"] if item["code"] != "determination_missing")
            if messages:
                raise ValueError(f"签发前复核未通过：{messages}")

        pending = determination.get("pending_coverage", [])
        if pending:
            if handling not in ("continue", "supplement"):
                handling = "supplement"
        else:
            handling = handling or "continue"
        if handling not in ("continue", "supplement"):
            raise ValueError("handling 只能是 continue（继续旧案）或 supplement（安排扩大区补勘）")

        # 复查由两项核定共同决定：水源距离进入保护阈值，或人为干扰已达“强”。
        # 人为干扰同时决定复查优先级（高/中/低）和派工说明。
        recheck_required = bool(
            determination.get("impacted") is True
            or determination.get("disturbance_level") == "强"
        )
        disturbance_review = determination.get("disturbance_level") == "强"
        recheck_basis: list[str] = []
        if determination.get("impacted") is True:
            recheck_basis.append(
                f"距水源 {_fmt_m(determination['measured_distance_m'])} 米，"
                f"进入 {_fmt_m(determination['threshold_m'])} 米保护阈值"
            )
        if disturbance_review:
            recheck_basis.append(f"人为干扰为「{determination.get('disturbance') or '强'}」")
        dispatch_hint = f"复核人为干扰：{determination.get('disturbance') or '未记录'}"

        receipt_rows = store.rows(RECEIPT_TABLE)
        determination_snapshot = {
            "determination_id": determination["id"],
            "determination_version": determination.get("determination_version", 1),
            "survey_id": determination["survey_id"],
            "zone": determination["zone"],
            "coverage": list(determination["coverage"]),
            "confirmed_coverage": list(determination["confirmed_coverage"]),
            "pending_coverage": list(determination["pending_coverage"]),
            "threshold_m": determination["threshold_m"],
            "threshold_regime": determination["threshold_regime"],
            "policy_id": determination["policy_id"],
            "measured_distance_m": determination["measured_distance_m"],
            "impacted": determination["impacted"],
            "impact_scope": determination["impact_scope"],
            "original_boundary": determination.get("original_boundary", ""),
            "expanded_basis": determination.get("expanded_basis", ""),
            "disturbance_level": determination.get("disturbance_level"),
            "priority": determination.get("priority"),
            "recheck_basis": recheck_basis,
        }
        digest = hashlib.sha256(
            json.dumps(determination_snapshot, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        receipt = {
            "id": store.next_id(RECEIPT_TABLE),
            "assessment_id": int(assessment_id),
            "determination_id": determination["id"],
            "determination_version": determination.get("determination_version", 1),
            "determination_hash": digest,
            "determination_snapshot": copy.deepcopy(determination_snapshot),
            **copy.deepcopy(determination_snapshot),
            "handling": handling,
            "recheck_required": recheck_required,
            "recheck_generated": True,
            "recheck_basis": recheck_basis,
            "dispatch_hint": dispatch_hint,
            "recheck_zones": (
                list(determination["confirmed_coverage"]) if recheck_required else []
            ),
            "supplement_zones": (
                list(pending) if handling == "supplement" and pending else []
            ),
            "issued_by": str(issued_by or assessment.get("评估人", "") or "签发员"),
            "issued_at": _now(),
            "legacy": False,
        }
        receipt_rows.append(receipt)

        assessment["status"] = "已签发"
        assessment["pending"] = False
        assessment["abnormal"] = False
        assessment["签发回执"] = receipt["id"]
        assessment["impact_determination_id"] = determination["id"]
        assessment["片区影响判定"] = determination["id"]
        assessment["水源片区"] = determination["zone"]
        assessment["覆盖片区"] = list(determination["coverage"])
        assessment["保护阈值快照"] = determination["threshold_m"]
        assessment["实测距离快照"] = determination["measured_distance_m"]
        assessment["实测距离"] = determination["measured_distance_m"]
        assessment["保护阈值"] = determination["threshold_m"]
        assessment["阈值版本"] = determination["threshold_regime"]
        assessment["引用调查"] = determination["survey_id"]
        assessment["影响范围"] = determination["impact_scope"]
        assessment["签发说明"] = (
            "继续旧案" if handling == "continue" else "安排扩大区补勘"
        )
        if not assessment.get("评估日期"):
            assessment["评估日期"] = _today()

        determination["status"] = "已签发"
        determination["receipt_id"] = receipt["id"]
        determination["issued_at"] = receipt["issued_at"]
        determination["issued_by"] = receipt["issued_by"]

        self._create_rechecks(receipt, determination, handling)
        return {
            "ok": True,
            "message": f"威胁评估 {assessment_id} 已签发，复查范围已同步调查组",
            "receipt": copy.deepcopy(receipt),
            "already_issued": False,
            "assessment": copy.deepcopy(assessment),
            "determination": copy.deepcopy(determination),
        }

    def _create_rechecks(
        self,
        receipt: dict[str, Any],
        determination: dict[str, Any],
        handling: str,
    ) -> list[dict[str, Any]]:
        rows = store.rows(RECHECK_TABLE)
        if any(int(row.get("receipt_id", 0)) == int(receipt["id"]) for row in rows):
            return [row for row in rows if int(row.get("receipt_id", 0)) == int(receipt["id"])]

        created: list[dict[str, Any]] = []
        dispatch_zone = determination["zone"]
        # 旧案回执只做阈值回查，不重复生成派工单。
        if receipt.get("recheck_required") and receipt.get("recheck_generated", True):
            for scope in receipt.get("recheck_zones", []):
                todo = {
                    "id": store.next_id(RECHECK_TABLE),
                    "receipt_id": receipt["id"],
                    "assessment_id": receipt["assessment_id"],
                    "determination_id": determination["id"],
                    # 派工按水源片区聚合，具体核定范围放在 scope，便于调查组核对本次范围。
                    "zone": dispatch_zone,
                    "scope": [scope],
                    "receipt_coverage": list(receipt.get("coverage", [])),
                    "threshold_m": determination["threshold_m"],
                    "measured_distance_m": determination["measured_distance_m"],
                    "disturbance_level": determination.get("disturbance_level"),
                    "priority": determination.get("priority"),
                    "reason": "；".join(receipt.get("recheck_basis") or []) or (
                        f"距水源 {_fmt_m(determination['measured_distance_m'])} 米，"
                        f"未达 {_fmt_m(determination['threshold_m'])} 米"
                        f"{determination['threshold_regime']}保护阈值"
                    ),
                    "supporting_survey_id": determination["survey_id"],
                    "supporting_survey_ids": [determination["survey_id"]],
                    "supplemental_required": False,
                    "kind": "复查",
                    "status": "待领取",
                    "assigned_to": None,
                    "claimed_at": None,
                    "supplemental_survey_id": None,
                    "created_at": _now(),
                    "dispatch_note": (
                        f"派工片区：{dispatch_zone}；核定范围：{scope}；"
                        f"支持调查：#{determination['survey_id']}；"
                        f"{receipt.get('dispatch_hint', '')}"
                    ),
                }
                rows.append(todo)
                created.append(todo)

        if handling == "supplement":
            for scope in receipt.get("supplement_zones", []):
                todo = {
                    "id": store.next_id(RECHECK_TABLE),
                    "receipt_id": receipt["id"],
                    "assessment_id": receipt["assessment_id"],
                    "determination_id": determination["id"],
                    "zone": dispatch_zone,
                    "scope": [scope],
                    "receipt_coverage": list(receipt.get("coverage", [])),
                    "threshold_m": determination["threshold_m"],
                    "measured_distance_m": determination["measured_distance_m"],
                    "disturbance_level": determination.get("disturbance_level"),
                    "priority": determination.get("priority"),
                    "reason": "雨季扩大区尚缺现场确认，需补勘后核定影响范围",
                    "supporting_survey_id": determination["survey_id"],
                    "supporting_survey_ids": [determination["survey_id"]],
                    "supplemental_required": True,
                    "kind": "扩大区补勘",
                    "status": "待领取",
                    "assigned_to": None,
                    "claimed_at": None,
                    "supplemental_survey_id": None,
                    "created_at": _now(),
                    "dispatch_note": (
                        f"派工片区：{dispatch_zone}；待补勘范围：{scope}；"
                        f"支持调查：#{determination['survey_id']}"
                    ),
                }
                rows.append(todo)
                created.append(todo)
        return created

    def _receipt_for_assessment(self, assessment_id: int) -> dict[str, Any] | None:
        for row in store.rows(RECEIPT_TABLE):
            if int(row.get("assessment_id", 0)) == int(assessment_id):
                return row
        return None

    def _build_legacy_receipt(self, assessment: dict[str, Any]) -> dict[str, Any]:
        """历史已签发评估没有回执：按原签发时的阈值补一份只读快照。"""
        issued_date = assessment.get("评估日期") or assessment.get("签发日期")
        zone = str(assessment.get("水源片区") or assessment.get("评估对象") or "").strip()
        policy = self.policy_at(issued_date, zone)
        distance = _distance_from_assessment(assessment)
        coverage = _dedupe(assessment.get("覆盖片区") or []) or ([zone] if zone else [])
        # 已签发评估自带的阈值字段是当时核定结果，不能拿今天的生效策略覆盖它。
        snapshot_threshold = assessment.get("保护阈值快照", assessment.get("保护阈值"))
        threshold = parse_distance(snapshot_threshold) if snapshot_threshold is not None else None
        if threshold is None:
            threshold = float(policy["threshold_m"])
        impacted = (
            assessment.get("impacted")
            if isinstance(assessment.get("impacted"), bool)
            else (None if distance is None else distance <= threshold)
        )
        receipt = {
            "id": store.next_id(RECEIPT_TABLE),
            "assessment_id": int(assessment["id"]),
            "determination_id": None,
            "determination_version": 0,
            "determination_hash": None,
            "determination_snapshot": {},
            "zone": zone,
            "coverage": coverage,
            "confirmed_coverage": coverage,
            "pending_coverage": [],
            "threshold_m": threshold,
            "threshold_regime": str(assessment.get("阈值版本") or policy["regime"]),
            "policy_id": int(policy["id"]),
            "policy_effective_from": policy.get("effective_from"),
            "measured_distance_m": distance,
            "impacted": impacted,
            "impact_scope": str(assessment.get("影响范围", "")),
            "handling": "continue",
            "recheck_required": bool(impacted),
            "recheck_generated": False,
            "recheck_zones": coverage if impacted else [],
            "supplement_zones": [],
            "issued_by": str(assessment.get("评估人", "")),
            "issued_at": str(assessment.get("评估日期") or _now()),
            "legacy": True,
            "compat_note": "按原签发时的阈值回查；旧案复查已按签发时口径闭环，不重复派工",
        }
        store.rows(RECEIPT_TABLE).append(receipt)
        assessment["签发回执"] = receipt["id"]
        assessment["保护阈值快照"] = receipt["threshold_m"]
        assessment["实测距离快照"] = distance
        return receipt

    def ensure_legacy_receipts(self) -> list[dict[str, Any]]:
        created = []
        for assessment in store.rows(ASSESSMENT_MODULE):
            if assessment.get("status") != "已签发":
                continue
            if self._receipt_for_assessment(int(assessment["id"])) is not None:
                continue
            created.append(self._build_legacy_receipt(assessment))
        return created

    def list_receipts(self, *, assessment_id: int | None = None) -> list[dict[str, Any]]:
        self.ensure_legacy_receipts()
        rows = store.rows(RECEIPT_TABLE)
        result = [
            copy.deepcopy(row) for row in rows
            if assessment_id is None or int(row.get("assessment_id", 0)) == int(assessment_id)
        ]
        return sorted(result, key=lambda row: int(row.get("id", 0)))

    def get_receipt(self, receipt_id: int) -> dict[str, Any]:
        self.ensure_legacy_receipts()
        row = store.find(RECEIPT_TABLE, int(receipt_id))
        if row is None:
            raise ValueError(f"签发回执 {receipt_id} 不存在")
        determination = None
        if row.get("determination_id"):
            determination = store.find(IMPACT_TABLE, int(row["determination_id"]))
        assessment = store.find(ASSESSMENT_MODULE, int(row["assessment_id"]))
        return {
            "receipt": copy.deepcopy(row),
            "determination": copy.deepcopy(determination) if determination else None,
            "assessment": copy.deepcopy(assessment) if assessment else None,
        }

    def receipt_for_assessment(self, assessment_id: int) -> dict[str, Any]:
        self.ensure_legacy_receipts()
        receipt = self._receipt_for_assessment(int(assessment_id))
        if receipt is None:
            raise ValueError(f"威胁评估 {assessment_id} 尚未签发或没有回执")
        return self.get_receipt(int(receipt["id"]))["receipt"]

    # ---------- 复查待办 ----------

    def _survey_summary(self, survey_id: int | None) -> dict[str, Any] | None:
        if survey_id is None:
            return None
        survey = store.find(SURVEY_MODULE, int(survey_id))
        if survey is None:
            return None
        return {
            "id": survey["id"],
            "调查区域": survey.get("调查区域"),
            "植被类型": survey.get("植被类型"),
            "水源距离": survey.get("水源距离"),
            "人为干扰": survey.get("人为干扰"),
            "调查人": survey.get("调查人"),
            "调查日期": survey.get("调查日期"),
            "status": survey.get("status"),
        }

    def _enrich_recheck(self, row: dict[str, Any]) -> dict[str, Any]:
        item = copy.deepcopy(row)
        item["supporting_survey"] = self._survey_summary(item.get("supporting_survey_id"))
        item["supporting_surveys"] = [
            summary for summary in (
                self._survey_summary(survey_id)
                for survey_id in item.get("supporting_survey_ids", [])
            )
            if summary is not None
        ]
        item["dispatch"] = {
            "dispatchable": item.get("status") in ("待领取", "已领取"),
            "status": item.get("status"),
            "assignee": item.get("assigned_to"),
            "zone": item.get("zone"),
            "scope": item.get("scope", []),
            "supporting_survey_id": item.get("supporting_survey_id"),
            "supplemental_required": item.get("supplemental_required"),
        }
        item["start_supplement_from"] = item.get("supporting_survey_id")
        return item

    def list_rechecks(
        self,
        *,
        zone: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        receipt_id: int | None = None,
        assessment_id: int | None = None,
    ) -> list[dict[str, Any]]:
        self.ensure_legacy_receipts()
        rows = store.rows(RECHECK_TABLE)
        result = []
        for row in rows:
            if zone and zone != row.get("zone") and zone not in row.get("scope", []):
                continue
            if status and row.get("status") != status:
                continue
            if assignee and row.get("assigned_to") != assignee:
                continue
            if receipt_id is not None and int(row.get("receipt_id", 0)) != int(receipt_id):
                continue
            if assessment_id is not None and int(row.get("assessment_id", 0)) != int(assessment_id):
                continue
            result.append(self._enrich_recheck(row))
        # 派工顺序：复查优先于补勘，同级按高/中/低优先级，再按建立顺序。
        return sorted(
            result,
            key=lambda row: (
                0 if row.get("kind") == "复查" else 1,
                {"高": 0, "中": 1, "低": 2}.get(str(row.get("priority")), 3),
                int(row.get("id", 0)),
            ),
        )

    def get_recheck(self, recheck_id: int) -> dict[str, Any]:
        return self._enrich_recheck(self._recheck_row(recheck_id))

    def _recheck_row(self, recheck_id: int) -> dict[str, Any]:
        row = store.find(RECHECK_TABLE, int(recheck_id))
        if row is None:
            raise ValueError(f"复查待办 {recheck_id} 不存在")
        return row

    def claim_recheck(
        self,
        recheck_id: int,
        *,
        assignee: str,
        zones: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        row = self._recheck_row(recheck_id)
        if not str(assignee or "").strip():
            raise ValueError("领取复查待办需要填写调查组/领取人")
        if row.get("status") != "待领取":
            raise ValueError(f"复查待办 {recheck_id} 当前状态为「{row.get('status')}」，不能重复领取")
        if zones is not None:
            claimed_scope = _dedupe(zones)
            expected = _dedupe(row.get("scope", [row.get("zone")]))
            if claimed_scope != expected:
                raise ValueError(
                    f"本次核对范围 {'、'.join(claimed_scope) or '空'} 与待办范围 "
                    f"{'、'.join(expected)} 不一致"
                )
        row["status"] = "已领取"
        row["assigned_to"] = str(assignee).strip()
        row["claimed_at"] = _now()
        return {
            "ok": True,
            "message": f"复查待办 {recheck_id} 已领取，请从调查 #{row.get('supporting_survey_id')} 开始补勘",
            "recheck": self._enrich_recheck(row),
        }

    def start_supplement(
        self,
        recheck_id: int,
        *,
        assignee: str | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        row = self._recheck_row(recheck_id)
        if row.get("status") == "补勘中" and row.get("supplemental_survey_id"):
            survey = store.find(SURVEY_MODULE, int(row["supplemental_survey_id"]))
            return {
                "ok": True,
                "message": "补勘调查已在进行中",
                "recheck": self._enrich_recheck(row),
                "supplemental_survey": copy.deepcopy(survey) if survey else None,
            }
        if row.get("status") not in ("已领取", "待领取"):
            raise ValueError(f"复查待办 {recheck_id} 当前状态为「{row.get('status')}」，不能发起补勘")
        if row.get("status") == "待领取":
            raise ValueError("请先领取复查待办并核对本次范围，再从支持调查记录开始补勘")
        source = store.find(SURVEY_MODULE, int(row.get("supporting_survey_id", 0)))
        if source is None:
            raise ValueError(f"支持本次复查的调查 {row.get('supporting_survey_id')} 不存在")
        owner = str(assignee or row.get("assigned_to") or source.get("调查人", "") or "调查组")
        new_survey = {
            "id": store.next_id(SURVEY_MODULE),
            "调查区域": row.get("zone") or source.get("调查区域"),
            "植被类型": source.get("植被类型", ""),
            "水源距离": "",
            "人为干扰": source.get("人为干扰", ""),
            "食物丰富度": source.get("食物丰富度", ""),
            "调查人": owner,
            "调查日期": _today(),
            "备注说明": (
                f"由复查待办 #{recheck_id} 从调查 #{source['id']} 发起补勘；"
                f"复查范围：{'、'.join(row.get('scope', []))}"
            ),
            "status": "调查中",
            "pending": True,
            "abnormal": False,
            "补勘": True,
            "source_survey_id": int(source["id"]),
            "recheck_id": int(recheck_id),
            "复查范围": list(row.get("scope", [])),
            "复查原因": row.get("reason", ""),
        }
        if notes:
            new_survey["备注说明"] = f"{new_survey['备注说明']}；{notes}"
        store.rows(SURVEY_MODULE).append(new_survey)
        row["status"] = "补勘中"
        row["supplemental_survey_id"] = new_survey["id"]
        row["supplement_started_at"] = _now()
        return {
            "ok": True,
            "message": f"已从调查 #{source['id']} 发起补勘（调查 #{new_survey['id']}）",
            "recheck": self._enrich_recheck(row),
            "source_survey": copy.deepcopy(source),
            "supplemental_survey": copy.deepcopy(new_survey),
        }

    def zone_rechecks(self, zone: str) -> dict[str, Any]:
        items = self.list_rechecks(zone=zone)
        return {
            "zone": zone,
            "has_recheck": any(item.get("kind") == "复查" for item in items),
            "count": len(items),
            "items": items,
        }

    def survey_rechecks(self, survey_id: int) -> list[dict[str, Any]]:
        return [
            item for item in self.list_rechecks()
            if int(item.get("supporting_survey_id") or 0) == int(survey_id)
            or int(survey_id) in [int(value) for value in item.get("supporting_survey_ids", [])]
        ]


habitat_impact_service = HabitatImpactService()

# 模块级便捷入口：脚本和测试可以直接按动作名调用，不必先取单例。
create_determination = habitat_impact_service.create_determination
redetermine = habitat_impact_service.redetermine
submit_determination = habitat_impact_service.submit_determination
verify_assessment = habitat_impact_service.verify_assessment
issue_assessment = habitat_impact_service.issue_assessment
claim_recheck = habitat_impact_service.claim_recheck
start_supplement = habitat_impact_service.start_supplement
