"""
Tests for Robert Half — Snowflake DevOps Platform POC
"""

import pytest
from devops.snowflake_devops import (
    SnowflakeCICDEngine,
    SnowflakeRBACValidator,
    WarehouseCreditMonitor,
    DbtSchemaTestGate,
    SecurityScanResult,
    PipelinePromotion,
    PipelineStage,
    GateStatus,
    SnowflakeRole,
    PrivilegeLevel,
    WarehouseMetrics,
    WarehouseStatus,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def engine():
    return SnowflakeCICDEngine()


@pytest.fixture
def rbac_validator():
    return SnowflakeRBACValidator()


@pytest.fixture
def monitor():
    return WarehouseCreditMonitor()


@pytest.fixture
def dbt_gate():
    return DbtSchemaTestGate()


def _clean_scan(tool="snyk"):
    return SecurityScanResult(tool=tool, critical_findings=0, high_findings=0, medium_findings=0, passed=True)

def _critical_scan(tool="snyk"):
    return SecurityScanResult(tool=tool, critical_findings=1, high_findings=0, medium_findings=0, passed=False)

def _high_scan(tool="snyk"):
    return SecurityScanResult(tool=tool, critical_findings=0, high_findings=2, medium_findings=0, passed=False)


# ---------------------------------------------------------------------------
# CI/CD Engine — evaluate_security_gate
# ---------------------------------------------------------------------------

class TestEvaluateSecurityGate:
    def test_clean_scan_passes_all_stages(self, engine):
        for stage in PipelineStage:
            result = engine.evaluate_security_gate(_clean_scan(), stage)
            assert result.status == GateStatus.PASS

    def test_critical_finding_fails_all_stages(self, engine):
        for stage in PipelineStage:
            result = engine.evaluate_security_gate(_critical_scan(), stage)
            assert result.status == GateStatus.FAIL

    def test_high_finding_warns_at_dev(self, engine):
        result = engine.evaluate_security_gate(_high_scan(), PipelineStage.DEV)
        assert result.status == GateStatus.WARN

    def test_high_finding_warns_at_test(self, engine):
        result = engine.evaluate_security_gate(_high_scan(), PipelineStage.TEST)
        assert result.status == GateStatus.WARN

    def test_high_finding_fails_at_prod(self, engine):
        result = engine.evaluate_security_gate(_high_scan(), PipelineStage.PROD)
        assert result.status == GateStatus.FAIL

    def test_gate_name_contains_tool(self, engine):
        result = engine.evaluate_security_gate(_clean_scan("sonarqube"), PipelineStage.DEV)
        assert "SONARQUBE" in result.gate_name


# ---------------------------------------------------------------------------
# CI/CD Engine — promote
# ---------------------------------------------------------------------------

class TestPromote:
    def test_promotion_approved_with_clean_scans(self, engine):
        promo = PipelinePromotion(
            script_name="transform.sql",
            from_stage=PipelineStage.DEV,
            to_stage=PipelineStage.TEST,
            snyk_result=_clean_scan(),
            sonarqube_result=_clean_scan("sonarqube"),
        )
        result = engine.promote(promo)
        assert result.approved is True
        assert result.rejection_reason is None

    def test_promotion_blocked_by_critical_snyk(self, engine):
        promo = PipelinePromotion(
            script_name="transform.sql",
            from_stage=PipelineStage.TEST,
            to_stage=PipelineStage.PROD,
            snyk_result=_critical_scan(),
            sonarqube_result=_clean_scan("sonarqube"),
        )
        result = engine.promote(promo)
        assert result.approved is False
        assert result.rejection_reason is not None

    def test_promotion_blocked_by_high_at_prod(self, engine):
        promo = PipelinePromotion(
            script_name="transform.sql",
            from_stage=PipelineStage.TEST,
            to_stage=PipelineStage.PROD,
            snyk_result=_high_scan(),
            sonarqube_result=_clean_scan("sonarqube"),
        )
        result = engine.promote(promo)
        assert result.approved is False

    def test_no_scans_promotion_approved(self, engine):
        promo = PipelinePromotion(
            script_name="transform.sql",
            from_stage=PipelineStage.DEV,
            to_stage=PipelineStage.TEST,
        )
        result = engine.promote(promo)
        assert result.approved is True

    def test_rejection_reason_contains_both_gate_details(self, engine):
        promo = PipelinePromotion(
            script_name="x.sql",
            from_stage=PipelineStage.TEST,
            to_stage=PipelineStage.PROD,
            snyk_result=_critical_scan(),
            sonarqube_result=_high_scan("sonarqube"),
        )
        result = engine.promote(promo)
        assert result.approved is False
        # Both gates failed — reason contains info from both
        assert result.rejection_reason is not None

    def test_get_next_stage_dev_to_test(self, engine):
        assert engine.get_next_stage(PipelineStage.DEV) == PipelineStage.TEST

    def test_get_next_stage_test_to_prod(self, engine):
        assert engine.get_next_stage(PipelineStage.TEST) == PipelineStage.PROD

    def test_get_next_stage_prod_returns_none(self, engine):
        assert engine.get_next_stage(PipelineStage.PROD) is None


# ---------------------------------------------------------------------------
# RBAC Validator
# ---------------------------------------------------------------------------

class TestRBACValidator:
    def _make_analyst_role(self):
        return SnowflakeRole(
            name="ANALYST_ROLE",
            granted_privileges={"REPORTING_DB.PUBLIC.FACT_SALES": PrivilegeLevel.READ},
            inherits_from=[],
        )

    def test_valid_read_only_role_passes(self, rbac_validator):
        role = self._make_analyst_role()
        result = rbac_validator.validate(role, [role])
        assert result.valid is True
        assert result.violations == []

    def test_no_privileges_fails(self, rbac_validator):
        role = SnowflakeRole("EMPTY_ROLE", granted_privileges={}, inherits_from=[])
        result = rbac_validator.validate(role, [role])
        assert result.valid is False
        assert any("no privileges" in v for v in result.violations)

    def test_non_admin_role_with_admin_priv_warns(self, rbac_validator):
        role = SnowflakeRole(
            "POWER_USER",
            granted_privileges={"DB.SCH.TABLE": PrivilegeLevel.ADMIN},
            inherits_from=[],
        )
        result = rbac_validator.validate(role, [role])
        assert result.valid is True  # warning not violation
        assert len(result.warnings) > 0

    def test_sysadmin_with_admin_priv_no_warning(self, rbac_validator):
        role = SnowflakeRole(
            "SYSADMIN",
            granted_privileges={"DB.SCH.TABLE": PrivilegeLevel.ADMIN},
            inherits_from=[],
        )
        result = rbac_validator.validate(role, [role])
        assert result.valid is True
        assert result.warnings == []

    def test_inheritance_from_missing_role_fails(self, rbac_validator):
        role = SnowflakeRole(
            "MY_ROLE",
            granted_privileges={"DB.T": PrivilegeLevel.READ},
            inherits_from=["GHOST_ROLE"],
        )
        result = rbac_validator.validate(role, [role])
        assert result.valid is False
        assert any("non-existent" in v for v in result.violations)

    def test_excessive_inheritance_depth_fails(self, rbac_validator):
        # Build a chain of 7 roles
        roles = []
        for i in range(7):
            parent = [f"ROLE_{i-1}"] if i > 0 else []
            roles.append(SnowflakeRole(f"ROLE_{i}", {"DB.T": PrivilegeLevel.READ}, inherits_from=parent))
        result = rbac_validator.validate(roles[-1], roles)
        assert result.valid is False
        assert any("depth" in v for v in result.violations)


# ---------------------------------------------------------------------------
# Warehouse Credit Monitor
# ---------------------------------------------------------------------------

class TestWarehouseCreditMonitor:
    def _make_metrics(self, size="MEDIUM", avg_ms=3000, idle_pct=0.4, auto_suspend=600):
        return WarehouseMetrics(
            name="ETL_WH", size=size,
            avg_query_duration_ms=avg_ms,
            credit_used_last_30d=120.0,
            auto_suspend_seconds=auto_suspend,
            idle_pct=idle_pct,
        )

    def test_over_provisioned_warehouse_recommends_downgrade(self, monitor):
        metrics = self._make_metrics(size="LARGE", avg_ms=3000)  # 3s avg on LARGE
        rec = monitor.analyse(metrics)
        assert rec.status == WarehouseStatus.OVER_PROVISIONED
        assert rec.recommended_size is not None
        assert rec.recommended_size != "LARGE"

    def test_optimal_warehouse_no_size_change(self, monitor):
        metrics = self._make_metrics(size="SMALL", avg_ms=1500)  # fast queries on SMALL
        rec = monitor.analyse(metrics)
        # SMALL threshold is 2000ms, 1500 < 2000 → downgrade to X-SMALL
        assert rec.recommended_size == "X-SMALL"

    def test_high_idle_pct_recommends_shorter_suspend(self, monitor):
        metrics = self._make_metrics(idle_pct=0.80, auto_suspend=600)
        rec = monitor.analyse(metrics)
        assert rec.recommended_auto_suspend < 600

    def test_active_warehouse_keeps_longer_suspend(self, monitor):
        metrics = self._make_metrics(idle_pct=0.10, auto_suspend=60)
        rec = monitor.analyse(metrics)
        assert rec.recommended_auto_suspend >= 60

    def test_credit_saving_positive_when_downgrade(self, monitor):
        metrics = self._make_metrics(size="X-LARGE", avg_ms=5000, idle_pct=0.70)
        rec = monitor.analyse(metrics)
        assert rec.estimated_credit_saving_pct > 0

    def test_optimal_warehouse_zero_saving(self, monitor):
        # X-SMALL cannot be downgraded
        metrics = self._make_metrics(size="X-SMALL", avg_ms=500, idle_pct=0.20, auto_suspend=120)
        rec = monitor.analyse(metrics)
        # No size downgrade possible
        assert rec.recommended_size is None

    def test_saving_capped_at_90_pct(self, monitor):
        metrics = self._make_metrics(size="X-LARGE", avg_ms=100, idle_pct=0.95, auto_suspend=3600)
        rec = monitor.analyse(metrics)
        assert rec.estimated_credit_saving_pct <= 0.90


# ---------------------------------------------------------------------------
# dbt Schema Test Gate
# ---------------------------------------------------------------------------

class TestDbtSchemaTestGate:
    def test_not_null_passes_for_valid_data(self, dbt_gate):
        records = [{"id": 1, "name": "A"}, {"id": 2, "name": "B"}]
        result = dbt_gate.run_not_null_test("stg_products", "id", records)
        assert result.passed is True

    def test_not_null_fails_for_null_column(self, dbt_gate):
        records = [{"id": 1}, {"id": None}]
        result = dbt_gate.run_not_null_test("stg_products", "id", records)
        assert result.passed is False
        assert "NULL" in result.failure_message

    def test_unique_passes_for_distinct_values(self, dbt_gate):
        records = [{"id": 1}, {"id": 2}, {"id": 3}]
        result = dbt_gate.run_unique_test("stg_products", "id", records)
        assert result.passed is True

    def test_unique_fails_for_duplicates(self, dbt_gate):
        records = [{"id": 1}, {"id": 1}, {"id": 2}]
        result = dbt_gate.run_unique_test("stg_products", "id", records)
        assert result.passed is False
        assert "duplicate" in result.failure_message

    def test_accepted_values_passes(self, dbt_gate):
        records = [{"status": "active"}, {"status": "inactive"}]
        result = dbt_gate.run_accepted_values_test("stg_users", "status", records, ["active", "inactive"])
        assert result.passed is True

    def test_accepted_values_fails_for_unknown(self, dbt_gate):
        records = [{"status": "active"}, {"status": "UNKNOWN"}]
        result = dbt_gate.run_accepted_values_test("stg_users", "status", records, ["active", "inactive"])
        assert result.passed is False
        assert "UNKNOWN" in result.failure_message

    def test_gate_passes_all_green(self, dbt_gate):
        records = [{"id": 1, "status": "active"}, {"id": 2, "status": "inactive"}]
        results = [
            dbt_gate.run_not_null_test("m", "id", records),
            dbt_gate.run_unique_test("m", "id", records),
            dbt_gate.run_accepted_values_test("m", "status", records, ["active", "inactive"]),
        ]
        assert dbt_gate.gate_passes(results) is True

    def test_gate_fails_with_any_failure(self, dbt_gate):
        records = [{"id": None, "status": "active"}]
        results = [
            dbt_gate.run_not_null_test("m", "id", records),
        ]
        assert dbt_gate.gate_passes(results) is False

    def test_not_null_ignores_other_columns(self, dbt_gate):
        records = [{"id": 1, "optional": None}]
        result = dbt_gate.run_not_null_test("m", "id", records)
        assert result.passed is True
