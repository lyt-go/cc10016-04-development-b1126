"""威胁评估领域服务：签发前接入片区影响判定复核，其余状态流转走通用骨架。"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.habitat_impact import habitat_impact_service


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    OPERATION_TERM = "开始评估"
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新"}
    NEGATIVE_ACTIONS = []

    def run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        if action == "签发报告" and habitat_impact_service.is_habitat_related(entry):
            try:
                result = habitat_impact_service.issue_assessment(
                    entry_id, issued_by=str(entry.get("评估人", "") or "签发员"))
            except ValueError as error:
                return None, str(error)
            assessment = result.get("assessment", entry)
            return assessment, result["message"]
        if action == "申请更新":
            entry["pending"] = True
            # 已签发评估申请更新后，调查组复查清单按新状态重新排队。
        return super().run_action(entry_id, action)
