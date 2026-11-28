"""内存数据仓库：给每个业务模块准备一份可筛选、可流转的示例数据。

真实项目里这里会换成数据库访问层；当前实现只依赖标准库，保证克隆下来就能起。
"""
from __future__ import annotations

from typing import Any

from app.seed import SEED_ROWS


# 内部协作表：不参与“18 个业务模块”的统计，但和其他业务表一样可按 key 读写。
# 片区影响判定、签发回执和复查待办需要在内存里留痕，以便调查组和威胁评估共用。
AUX_TABLES = {
    "habitat_impact": "habitat_impact",
    "habitat_impacts": "habitat_impact",
    "impact_determination": "habitat_impact",
    "impact_determinations": "habitat_impact",
    "habitat_zone_impact": "habitat_impact",
    "zone_impact": "habitat_impact",
    "zone_impacts": "habitat_impact",
    "habitat_recheck": "habitat_recheck",
    "habitat_rechecks": "habitat_recheck",
    "recheck": "habitat_recheck",
    "rechecks": "habitat_recheck",
    "habitat_receipt": "habitat_receipt",
    "habitat_receipts": "habitat_receipt",
    "habitat_issue_receipt": "habitat_receipt",
    "habitat_issue_receipts": "habitat_receipt",
    "habitat_threshold_policy": "habitat_threshold_policy",
    "threshold_policy": "habitat_threshold_policy",
    "threshold_policies": "habitat_threshold_policy",
}


class Store:
    def __init__(self) -> None:
        self._tables: dict[str, list[dict[str, Any]]] = {
            name: [dict(row) for row in rows] for name, rows in SEED_ROWS.items()
        }
        self._aux_tables: dict[str, list[dict[str, Any]]] = {}

    def module_names(self) -> list[str]:
        """只返回 18 个对外业务模块；片区影响判定等协作表不在此列。"""
        return sorted(self._tables)

    def rows(self, module: str) -> list[dict[str, Any]]:
        canonical = AUX_TABLES.get(module)
        if canonical:
            return self._aux_tables.setdefault(canonical, [])
        return self._tables.setdefault(module, [])

    def is_aux(self, module: str) -> bool:
        return module in AUX_TABLES

    def find(self, module: str, entry_id: int) -> dict[str, Any] | None:
        for row in self.rows(module):
            if int(row.get("id", 0)) == entry_id:
                return row
        return None

    def next_id(self, module: str) -> int:
        return max((int(row.get("id", 0)) for row in self.rows(module)), default=0) + 1

    def reset_aux(self) -> None:
        """测试或重新演示时清空协作表；业务模板块数据不受影响。"""
        self._aux_tables.clear()

    def overview(self) -> dict[str, object]:
        modules: list[dict[str, object]] = []
        for name in self.module_names():
            rows = self.rows(name)
            modules.append({
                "name": name,
                "created": len(rows),
                "pending": sum(1 for row in rows if row.get("pending")),
                "abnormal": sum(1 for row in rows if row.get("abnormal")),
            })
        cards = [
            {"label": "业务模块", "value": len(modules)},
            {"label": "今日新增", "value": sum(int(item["created"]) for item in modules)},
            {"label": "待处理", "value": sum(int(item["pending"]) for item in modules)},
            {"label": "异常量", "value": sum(int(item["abnormal"]) for item in modules)},
        ]
        return {"cards": cards, "modules": modules}


store = Store()
