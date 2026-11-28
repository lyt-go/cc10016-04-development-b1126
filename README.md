# 野生动物追踪与研究系统

生态学家、野外考察队员和数据分析师共同追踪野生动物活动轨迹，记录行为观测数据，分析种群迁徙规律后按研究周期汇总报告。

这是一个前后端分离的管理平台：前端 Vue 3 + Vite + TypeScript，后端 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/domain/habitat_survey.ts     水源距离/阈值/复查优先级的前端同构规则
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/routers/habitat_impact.py 片区影响判定、签发回执与复查派工接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/habitat_impact.py 片区影响判定/阈值/回执/复查待办
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 物种登记 | `species_register` | 物种档案 | 物种名称、保护等级、分布区域 |
| 追踪设备 | `tracking_device` | 设备档案 | 设备编号、设备类型、佩戴对象 |
| 位置记录 | `location_record` | 位置数据 | 设备编号、经纬度、海拔高度 |
| 行为观测 | `behavior_observe` | 观测记录 | 观测对象、行为类型、起止时间 |
| 栖息地调查 | `habitat_survey` | 调查数据 | 调查区域、植被类型、水源距离 |
| 种群普查 | `population_census` | 普查记录 | 普查区域、目标物种、调查方法 |
| 迁徙路线 | `migration_track` | 迁徙路径 | 追踪个体、起点区域、途经区域 |
| 救护记录 | `rescue_record` | 救护档案 | 救护对象、发现地点、伤病情況 |
| 遗传样本 | `genetic_sample` | 样本档案 | 样本编号、来源个体、样本类型 |
| 巡护记录 | `patrol_record` | 巡护日志 | 巡护路线、巡护人员、发现情况 |
| 影像档案 | `photo_archive` | 影像记录 | 拍摄对象、拍摄地点、影像类型 |
| 研究成果 | `research_output` | 研究产出 | 成果标题、研究主题、作者团队 |
| 威胁评估 | `threat_assessment` | 评估报告 | 评估对象、威胁类别、威胁程度 |
| 装备管理 | `equipment_mgmt` | 装备档案 | 装备名称、装备类型、购入日期 |
| 公众宣教 | `public_education` | 宣教资料 | 资料名称、宣教主题、目标受众 |
| 合作项目 | `cooperation_project` | 项目档案 | 项目名称、合作机构、项目周期 |
| 数据分析 | `data_analysis` | 分析记录 | 分析主题、数据来源、分析方法 |
| 年度总结 | `annual_summary` | 总结报告 | 报告年份、覆盖物种、主要发现 |

## 栖息地调查复查链路

栖息地调查不只看植被，还要按**水源距离**和**人为干扰**核定是否需要复查。
完整链路是“调查 -> 片区影响判定 -> 威胁评估签发 -> 调查组复查派工”。

### 业务规则

| 规则 | 说明 |
| --- | --- |
| 试算 vs 正式判定 | 待调查/调查中/需复查只能试算；只有「已报告」调查能提交正式判定 |
| 缺测距离 | 结果记为「缺测待核」，既不按 0 米落入保护范围，也不能提交/签发 |
| 阈值版本 | 常规 300 米、雨季 500 米；切换后新进调查按当前阈值判定 |
| 在途评估 | 签发前复核判定的阈值版本、片区和实测距离；版本变化先按当前阈值重新判定 |
| 签发回执 | 阈值、实测距离、影响范围来自同一份判定快照，并带判定版本与哈希 |
| 已有签发评估 | 没有回执的旧案按原签发时日期回查阈值补兼容回执，不追溯改写、不重复派工 |
| 雨季扩大区 | 未现场确认的扩大片区单列为 `pending_coverage`；签发员选继续旧案或安排补勘 |
| 复查派工 | 水源距离进入保护阈值或人为干扰为「强」时生成待办，带片区范围、支持调查 ID 和优先级 |
| 领取与补勘 | 调查组领取时核对本次范围，必须从支持该复查的调查记录发起补勘 |

### 接口

```text
GET  /api/habitat-impact/policies                       阈值版本
POST /api/habitat-impact/policies/activate              切换常规/雨季阈值
POST /api/habitat-impact/determinations                 建立片区影响判定（试算/正式）
POST /api/habitat-impact/determinations/{id}/submit     提交威胁评估
POST /api/habitat-impact/determinations/{id}/redetermine 按当前阈值重新判定
GET  /api/habitat-impact/assessments/{id}/verification  签发前复核
POST /api/habitat-impact/assessments/{id}/issue         签发并生成回执+复查待办
GET  /api/habitat-impact/assessments/{id}/receipt       按评估取签发回执
GET  /api/habitat-impact/receipts/{id}                   回执详情（含判定快照）
GET  /api/habitat-impact/zones/{zone}/rechecks           某片区有无复查工作
GET  /api/habitat-impact/rechecks?status=待领取          派工清单
POST /api/habitat-impact/rechecks/{id}/claim            调查组领取（核对范围）
POST /api/habitat-impact/rechecks/{id}/supplement       从支持调查发起补勘
POST /api/cross/habitat-impact/pipeline                 一键跑通整条链路
```

### 示例数据

种子数据在「北坡水源地」准备了三份对照调查：调查 `#4`（280 米）、调查 `#5`
（420 米）、调查 `#6`（缺测），以及调查中的 `#7`。威胁评估 `#5` 是调查 `#4`
按 300 米常规阈值签发的旧案（按原签发口径回查）；评估 `#4` 引用调查 `#5`，
在雨季前送评估但未签发。切换到雨季阈值后签发评估 `#4`，回执会显示 500 米 /
420 米及原边界/扩大区的同一次核定，并可在 `/zones/北坡水源地/rechecks`
确认该片区生成了复查与扩大区补勘待办。

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 每个模块仍保留独立`backend/app/services/<模块>.py`；纯前端保留
  `frontend/src/domain/<模块>.ts`，用于承载真实业务差异并维持36题位容量。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。

领域：应用开发
子方向：web前端/全栈开发
