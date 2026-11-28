"""片区影响判定 + 威胁评估签发 + 复查派工的端到端测试。"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.habitat_impact import habitat_impact_service as svc
from app.store import store
from app.services import service_for


class HabitatImpactTestBase(unittest.TestCase):
    def setUp(self) -> None:
        store.reset_aux()
        self._survey_seed = [dict(row) for row in store.rows("habitat_survey")]
        self._assessment_seed = [dict(row) for row in store.rows("threat_assessment")]

    def tearDown(self) -> None:
        store.rows("habitat_survey")[:] = [dict(row) for row in self._survey_seed]
        store.rows("threat_assessment")[:] = [dict(row) for row in self._assessment_seed]
        store.reset_aux()

    def _survey(self, distance: str, status: str = "已报告", zone: str = "北坡水源地", **extra):
        rows = store.rows("habitat_survey")
        row = {
            "id": store.next_id("habitat_survey"),
            "status": status,
            "pending": True,
            "abnormal": False,
            "调查区域": zone,
            "植被类型": "针阔混交林",
            "水源距离": distance,
            "人为干扰": "中度",
            "食物丰富度": "中等",
            "调查人": "测试调查员",
            "调查日期": "2026-11-01",
            "备注说明": "",
        }
        row.update(extra)
        rows.append(row)
        return row

    def _assessment(self, zone: str = "北坡水源地", status: str = "评估中", **extra):
        rows = store.rows("threat_assessment")
        row = {
            "id": store.next_id("threat_assessment"),
            "status": status,
            "pending": True,
            "abnormal": False,
            "评估对象": zone,
            "威胁类别": "水源距离超保护阈值",
            "威胁程度": "中",
            "影响范围": "",
            "缓解建议": "",
            "评估人": "测试签发员",
            "评估日期": "2026-05-20",
            "备注说明": "",
        }
        row.update(extra)
        rows.append(row)
        return row


class TestDistanceParsing(HabitatImpactTestBase):
    def test_parse_distance_variants(self):
        self.assertEqual(svc.parse_distance("280 米"), 280.0)
        self.assertEqual(svc.parse_distance("420m"), 420.0)
        self.assertEqual(svc.parse_distance("距水源420米"), 420.0)
        self.assertEqual(svc.parse_distance(360), 360.0)

    def test_missing_distance_is_not_zero(self):
        for value in ("", "  ", "未测", "缺测", "-", "N/A", None, "不详"):
            self.assertIsNone(svc.parse_distance(value), f"{value!r} 不应解析为距离")


class TestTrialAndFormal(HabitatImpactTestBase):
    def test_in_progress_survey_can_only_trial(self):
        survey = self._survey("280 米", status="调查中")
        trial = svc.create_determination(survey["id"], trial=True)
        self.assertTrue(trial["trial"])
        self.assertEqual(trial["result"], "超出保护阈值")
        with self.assertRaises(ValueError):
            svc.create_determination(survey["id"], formal=True)

    def test_trial_cannot_submit(self):
        survey = self._survey("280 米", status="调查中")
        trial = svc.create_determination(survey["id"], trial=True)
        with self.assertRaises(ValueError):
            svc.submit_determination(trial["id"])

    def test_reported_survey_formal_and_submit(self):
        survey = self._survey("280 米")
        det = svc.create_determination(survey["id"])
        self.assertFalse(det["trial"])
        result = svc.submit_determination(det["id"], actor="调查组")
        self.assertTrue(result["ok"])
        self.assertEqual(result["assessment"]["status"], "待评估")
        self.assertEqual(result["assessment"]["实测距离"], 280.0)

    def test_missing_distance_cannot_submit(self):
        survey = self._survey("")
        det = svc.create_determination(survey["id"])
        self.assertEqual(det["result"], "缺测待核")
        self.assertIsNone(det["measured_distance_m"])
        with self.assertRaises(ValueError):
            svc.submit_determination(det["id"])


class TestThresholdRegime(HabitatImpactTestBase):
    def test_280_and_420_differ_by_threshold(self):
        survey_280 = self._survey("280 米")
        survey_420 = self._survey("420 米")
        regular = svc.active_policy()
        self.assertEqual(regular["threshold_m"], 300.0)
        self.assertTrue(svc.create_determination(survey_280["id"])["impacted"])
        self.assertFalse(svc.create_determination(survey_420["id"])["impacted"])

        svc.activate_policy(regime="雨季", actor="雨季值班")
        active = svc.active_policy()
        self.assertEqual(active["threshold_m"], 500.0)
        det_280 = svc.create_determination(survey_280["id"])
        det_420 = svc.create_determination(survey_420["id"])
        self.assertTrue(det_280["impacted"])
        self.assertTrue(det_420["impacted"])
        self.assertEqual(det_420["threshold_regime"], "雨季")

    def test_in_flight_assessment_rechecked_on_issue(self):
        svc.activate_policy(regime="雨季")
        survey = self._survey("420 米")
        assessment = self._assessment()
        det = svc.create_determination(
            survey["id"],
            coverage=["北坡水源地"],
            distance_m=420,
            policy_id=1,  # 旧判定仍按常规 300 米阈值
            assessment_id=assessment["id"],
        )
        self.assertEqual(det["threshold_m"], 300.0)
        verification = svc.verify_assessment(assessment["id"])
        self.assertTrue(verification["needs_redetermination"])
        codes = {item["code"] for item in verification["issues"]}
        self.assertIn("threshold_changed", codes)

        issued = svc.issue_assessment(assessment["id"], issued_by="签发员")
        self.assertTrue(issued["ok"])
        receipt = issued["receipt"]
        self.assertEqual(receipt["threshold_m"], 500.0)
        self.assertEqual(receipt["threshold_regime"], "雨季")
        self.assertEqual(receipt["measured_distance_m"], 420.0)
        self.assertTrue(receipt["recheck_required"])

    def test_receipt_is_frozen_snapshot(self):
        survey = self._survey("420 米")
        assessment = self._assessment()
        svc.create_determination(survey["id"], assessment_id=assessment["id"])
        issued = svc.issue_assessment(assessment["id"])
        receipt = issued["receipt"]
        self.assertEqual(receipt["threshold_m"], 300.0)
        svc.activate_policy(regime="雨季")
        stored = svc.get_receipt(receipt["id"])
        self.assertEqual(stored["receipt"]["threshold_m"], 300.0)
        self.assertEqual(stored["receipt"]["determination_id"], receipt["determination_id"])


class TestExpandedArea(HabitatImpactTestBase):
    def test_expanded_area_without_confirmation_produces_supplement(self):
        svc.activate_policy(regime="雨季")
        survey = self._survey("420 米")
        assessment = self._assessment()
        det = svc.create_determination(
            survey["id"],
            coverage=["北坡水源地-原边界"],
            expanded_coverage=["北坡水源地-雨季扩大区"],
            expanded_area=True,
            expanded_area_confirmed=False,
            original_boundary="沿溪流 300 米缓冲带",
            expanded_basis="雨季水面上涨后的临时营地范围",
            assessment_id=assessment["id"],
        )
        self.assertEqual(det["pending_coverage"], ["北坡水源地-雨季扩大区"])
        self.assertEqual(det["confirmed_coverage"], ["北坡水源地-原边界"])

        issued = svc.issue_assessment(assessment["id"], handling="supplement")
        receipt = issued["receipt"]
        self.assertEqual(receipt["supplement_zones"], ["北坡水源地-雨季扩大区"])
        self.assertEqual(receipt["recheck_zones"], ["北坡水源地-原边界"])

        todos = svc.list_rechecks(receipt_id=receipt["id"])
        kinds = {item["kind"] for item in todos}
        self.assertEqual(kinds, {"复查", "扩大区补勘"})

    def test_continue_old_case_still_leaves_pending_note(self):
        svc.activate_policy(regime="雨季")
        survey = self._survey("420 米")
        assessment = self._assessment()
        svc.create_determination(
            survey["id"],
            coverage=["北坡水源地-原边界"],
            expanded_coverage=["北坡水源地-雨季扩大区"],
            expanded_area=True,
            expanded_area_confirmed=False,
            assessment_id=assessment["id"],
        )
        issued = svc.issue_assessment(assessment["id"], handling="continue")
        receipt = issued["receipt"]
        self.assertEqual(receipt["handling"], "continue")
        self.assertEqual(receipt["supplement_zones"], [])
        self.assertEqual(receipt["pending_coverage"], ["北坡水源地-雨季扩大区"])


class TestRecheckFlow(HabitatImpactTestBase):
    def _issue_420(self, confirmed: bool = False, pending: bool = False):
        svc.activate_policy(regime="雨季")
        survey = self._survey("420 米")
        assessment = self._assessment()
        svc.create_determination(
            survey["id"],
            coverage=["北坡水源地"],
            expanded_coverage=["北坡水源地-雨季扩大区"] if pending else None,
            expanded_area=pending,
            expanded_area_confirmed=confirmed,
            assessment_id=assessment["id"],
        )
        issued = svc.issue_assessment(
            assessment["id"], handling="supplement" if pending and not confirmed else "continue")
        return survey, assessment, issued

    def test_recheck_synced_to_survey_team(self):
        survey, assessment, issued = self._issue_420()
        receipt = issued["receipt"]
        todos = svc.list_rechecks(receipt_id=receipt["id"])
        self.assertEqual(len(todos), 1)
        todo = todos[0]
        self.assertEqual(todo["zone"], "北坡水源地")
        self.assertEqual(todo["supporting_survey_id"], survey["id"])
        self.assertEqual(todo["supporting_survey"]["id"], survey["id"])
        self.assertEqual(todo["status"], "待领取")
        self.assertTrue(todo["dispatch"]["dispatchable"])

        zone_view = svc.zone_rechecks("北坡水源地")
        self.assertTrue(zone_view["has_recheck"])
        self.assertEqual(zone_view["count"], 1)

    def test_claim_checks_scope_and_shows_supporting_survey(self):
        survey, assessment, issued = self._issue_420()
        todo = svc.list_rechecks(receipt_id=issued["receipt"]["id"])[0]

        with self.assertRaises(ValueError):
            svc.claim_recheck(todo["id"], assignee="调查组-甲", zones=["别的片区"])

        claimed = svc.claim_recheck(todo["id"], assignee="调查组-甲", zones=["北坡水源地"])
        self.assertEqual(claimed["recheck"]["status"], "已领取")
        self.assertEqual(claimed["recheck"]["assigned_to"], "调查组-甲")
        self.assertEqual(claimed["recheck"]["supporting_survey"]["id"], survey["id"])
        self.assertIn(f"#{survey['id']}", claimed["message"])

    def test_start_supplement_from_supporting_survey(self):
        survey, assessment, issued = self._issue_420()
        todo = svc.list_rechecks(receipt_id=issued["receipt"]["id"])[0]
        with self.assertRaises(ValueError):
            svc.start_supplement(todo["id"], assignee="调查组-甲")
        svc.claim_recheck(todo["id"], assignee="调查组-甲", zones=["北坡水源地"])
        started = svc.start_supplement(todo["id"], assignee="调查组-甲")
        supplemental = started["supplemental_survey"]
        self.assertEqual(supplemental["source_survey_id"], survey["id"])
        self.assertEqual(supplemental["status"], "调查中")
        self.assertEqual(supplemental["调查区域"], "北坡水源地")
        self.assertEqual(started["recheck"]["status"], "补勘中")

    def test_supplement_recheck_created_for_unconfirmed_expansion(self):
        survey, assessment, issued = self._issue_420(pending=True)
        todos = svc.list_rechecks(receipt_id=issued["receipt"]["id"])
        kinds = {todo["kind"] for todo in todos}
        self.assertEqual(kinds, {"复查", "扩大区补勘"})
        supplement = next(todo for todo in todos if todo["kind"] == "扩大区补勘")
        self.assertTrue(supplement["supplemental_required"])


class TestLegacyCompatibility(HabitatImpactTestBase):
    def test_existing_issued_assessment_gets_receipt_by_original_threshold(self):
        assessment = self._assessment(
            status="已签发",
            **{"评估日期": "2026-05-15", "实测距离": 280, "保护阈值": 300, "水源片区": "北坡水源地"},
        )
        svc.activate_policy(regime="雨季")
        receipt = svc.receipt_for_assessment(assessment["id"])
        self.assertTrue(receipt["legacy"])
        self.assertEqual(receipt["threshold_m"], 300.0)
        # 280 米在 300 米常规阈值内，旧案当时已闭环；只保留回查结论，不重复派工。
        self.assertTrue(receipt["recheck_required"])
        self.assertFalse(receipt["recheck_generated"])
        self.assertEqual(svc.list_rechecks(assessment_id=assessment["id"]), [])

    def test_issue_already_issued_is_idempotent(self):
        survey = self._survey("420 米")
        assessment = self._assessment()
        svc.create_determination(survey["id"], assessment_id=assessment["id"])
        first = svc.issue_assessment(assessment["id"])
        second = svc.issue_assessment(assessment["id"])
        self.assertTrue(second["already_issued"])
        self.assertEqual(first["receipt"]["id"], second["receipt"]["id"])
        self.assertEqual(len(svc.list_receipts(assessment_id=assessment["id"])), 1)


class TestThresholdActionGuard(HabitatImpactTestBase):
    def test_missing_distance_blocks_issue_via_service(self):
        svc.activate_policy(regime="雨季")
        survey = self._survey("")
        assessment = self._assessment()
        svc.create_determination(survey["id"], assessment_id=assessment["id"])
        with self.assertRaises(ValueError):
            svc.issue_assessment(assessment["id"])

    def test_generic_action_route_uses_issue_guard(self):
        svc.activate_policy(regime="雨季")
        survey = self._survey("420 米")
        assessment = self._assessment()
        svc.create_determination(survey["id"], assessment_id=assessment["id"])
        entry, message = service_for("threat_assessment").run_action(assessment["id"], "签发报告")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["status"], "已签发")
        self.assertIn("签发", message)
        self.assertEqual(len(svc.list_receipts(assessment_id=assessment["id"])), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestNarrativeScenario(HabitatImpactTestBase):
    """复现需求场景：同片区 280/420/缺测，切雨季后在途评估签发并回执确认复查。"""

    def test_seeded_north_slope_case(self):
        # 种子数据里 4=280米已报告、5=420米已报告、6=缺测已报告、7=调查中。
        surveys = {row["id"]: row for row in store.rows("habitat_survey") if row["id"] in (4, 5, 6, 7)}
        self.assertEqual(surveys[4]["调查区域"], "北坡水源地")
        self.assertEqual(surveys[4]["水源距离"], "280 米")
        self.assertEqual(surveys[5]["水源距离"], "420 米")
        self.assertIsNone(svc.parse_distance(surveys[6]["水源距离"]))
        self.assertEqual(surveys[7]["status"], "调查中")

        regular = svc.active_policy()
        self.assertEqual(regular["threshold_m"], 300.0)
        self.assertTrue(svc.create_determination(4)["impacted"])
        self.assertFalse(svc.create_determination(5)["impacted"])
        missing = svc.create_determination(6)
        self.assertEqual(missing["result"], "缺测待核")
        with self.assertRaises(ValueError):
            svc.submit_determination(missing["id"])
        trial = svc.create_determination(7, trial=True)
        self.assertTrue(trial["trial"])
        with self.assertRaises(ValueError):
            svc.submit_determination(trial["id"])

        # 切到雨季 500 米：新进调查按雨季重新判定。
        svc.activate_policy(regime="雨季")
        for survey_id in (4, 5):
            det = svc.create_determination(survey_id)
            self.assertEqual(det["threshold_m"], 500.0)
            self.assertTrue(det["impacted"])

        # 在途评估 #4（调查 #5，420 米）在雨季签发：回执阈值/距离/范围同一次核定。
        issued = svc.issue_assessment(4, issued_by="签发员-顾行", handling="continue")
        receipt = issued["receipt"]
        self.assertEqual(receipt["threshold_m"], 500.0)
        self.assertEqual(receipt["threshold_regime"], "雨季")
        self.assertEqual(receipt["measured_distance_m"], 420.0)
        self.assertEqual(receipt["zone"], "北坡水源地")
        self.assertEqual(receipt["coverage"], ["北坡水源地-原边界", "北坡水源地-雨季扩大区"])
        self.assertEqual(receipt["pending_coverage"], ["北坡水源地-雨季扩大区"])
        self.assertEqual(receipt["original_boundary"], "沿北坡溪流两岸 300 米缓冲带，界桩编号 B-01 至 B-17")
        self.assertEqual(receipt["assessment_id"], 4)
        self.assertEqual(receipt["determination_id"], receipt["determination_snapshot"]["determination_id"])

        # 回执能回答“420 米所在片区有无复查工作”。
        zone = svc.zone_rechecks("北坡水源地")
        self.assertTrue(zone["has_recheck"])
        self.assertTrue(any(item["measured_distance_m"] == 420.0 for item in zone["items"]))
        todo = next(item for item in zone["items"] if item["measured_distance_m"] == 420.0)
        self.assertEqual(todo["supporting_survey_id"], 5)
        self.assertEqual(todo["status"], "待领取")

        # 旧签发评估 #5（调查 #4，280 米）按原签发时 300 米回查，不随雨季改写。
        legacy = svc.receipt_for_assessment(5)
        self.assertEqual(legacy["threshold_m"], 300.0)
        self.assertEqual(legacy["measured_distance_m"], 280.0)
        self.assertFalse(legacy["recheck_generated"])


class TestDeterminationVersioning(HabitatImpactTestBase):
    def test_replaced_determination_cannot_be_submitted(self):
        survey = self._survey("280 米")
        old = svc.create_determination(survey["id"])
        new = svc.redetermine(old["id"], notes="换阈值")
        self.assertEqual(new["determination_version"], 2)
        self.assertEqual(new["replaces"], old["id"])
        with self.assertRaises(ValueError):
            svc.submit_determination(old["id"])
        result = svc.submit_determination(new["id"])
        self.assertEqual(result["assessment"]["实测距离"], 280.0)

    def test_survey_actions_trial_and_submit(self):
        survey_svc = service_for("habitat_survey")
        trial_target = self._survey("420 米", status="调查中")
        entry, message = survey_svc.run_action(trial_target["id"], "试算影响")
        self.assertIsNotNone(entry)
        self.assertIn("试算完成", message)
        self.assertEqual(entry["status"], "调查中")

        report = self._survey("280 米")
        entry, message = survey_svc.run_action(report["id"], "提交判定")
        self.assertIsNotNone(entry)
        self.assertIn("已提交威胁评估", message)
        self.assertIn("威胁评估", entry)
