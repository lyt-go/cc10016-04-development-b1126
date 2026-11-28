"""栖息地调查领域服务：在通用骨架之上补上片区影响判定的登记与提交入口。

调查报告提交后，“已报告”是进入正式片区影响判定的前置状态；尚在调查的
记录只能通过影响判定接口试算，不能把试算结果提交威胁评估。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.habitat_impact import habitat_impact_service


class HabitatSurveyService(BaseModuleService):
    MODULE = "habitat_survey"
    ENTITY = "调查数据"
    OPERATION_TERM = "开始调查"
    LIST_FIELDS = ["调查区域", "植被类型", "水源距离", "人为干扰", "食物丰富度", "调查人", "调查日期", "备注说明"]
    REQUIRED_FIELDS = ["调查区域", "植被类型", "水源距离"]
    STATUS_ORDER = ["待调查", "调查中", "已报告", "需复查"]
    ACTION_RULES = {"开始调查": "调查中", "提交报告": "已报告", "申请复查": "需复查"}
    NEGATIVE_ACTIONS = []
    # 影响判定动作不改变调查状态，只读取当前记录生成/提交判定，故不放进 ACTION_RULES。
    IMPACT_ACTIONS = ("试算影响", "提交判定")

    def run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        if action in self.IMPACT_ACTIONS:
            return self._run_impact_action(entry_id, action)
        entry, message = super().run_action(entry_id, action)
        if entry is None:
            return entry, message
        if action == "提交报告":
            distance = habitat_impact_service.parse_distance(entry.get("水源距离"))
            if distance is None:
                # 报告可以提交，但缺测距离会一直标记到影响判定里，不能按 0 米送评估。
                entry["距离缺测"] = True
                entry["abnormal"] = True
            else:
                entry["距离缺测"] = False
        return entry, message

    def _run_impact_action(
        self, entry_id: int, action: str
    ) -> tuple[dict[str, Any] | None, str]:
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        try:
            if action == "试算影响":
                determination = habitat_impact_service.create_determination(
                    entry_id,
                    trial=True,
                    actor=str(entry.get("调查人", "")),
                    notes="调查页面试算",
                )
                entry["最近影响判定"] = determination["id"]
                entry["试算结论"] = determination["result"]
                entry["试算阈值"] = determination["threshold_m"]
                return entry, (
                    f"试算完成：{determination['result']}（{determination['impact_scope']}）"
                )

            determination = habitat_impact_service.create_determination(
                entry_id,
                formal=True,
                actor=str(entry.get("调查人", "")),
                notes="调查页面提交判定",
            )
            result = habitat_impact_service.submit_determination(
                determination["id"], actor=str(entry.get("调查人", "")))
            entry["最近影响判定"] = determination["id"]
            entry["判定结论"] = determination["result"]
            entry["威胁评估"] = result["assessment"]["id"]
            return entry, (
                f"判定已提交威胁评估 #{result['assessment']['id']}：{determination['result']}"
            )
        except ValueError as error:
            return None, str(error)

    def create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        entry, missing = super().create_entry(values)
        if entry is None:
            return entry, missing
        distance = habitat_impact_service.parse_distance(entry.get("水源距离"))
        if distance is None:
            entry["距离缺测"] = True
            entry["abnormal"] = True
        return entry, missing
