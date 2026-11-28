"""业务路由汇总：所有模块共用一套资源路由，由领域服务完成分派。"""
from __future__ import annotations

from app.routers import cross_module, habitat_impact, resource

# 固定前缀的路由必须排在通用资源路由 /api/{module} 之前，
# 否则 /api/cross/...、/api/habitat-impact/... 会被动态路径抢先匹配。
ROUTERS = [cross_module, habitat_impact, resource]
