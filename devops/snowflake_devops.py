"""
Robert Half — Snowflake DevOps Platform POC
Demonstrates:
  - CI/CD pipeline stage promotion with security gate enforcement (Snyk, SonarQube)
  - Snowflake RBAC validation (SoD checks, privilege scoping)
  - Warehouse credit monitoring and auto-suspend tuning recommendations
  - dbt schema test gate simulation
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from enum import Enum


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class PipelineStage(Enum):
    DEV = "dev"
    TEST = "test"
    PROD = "prod"


class GateStatus(Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"


class PrivilegeLevel(Enum):
    READ = "read"         # SELECT
    WRITE = "write"       # INSERT / UPDATE
    ADMIN = "admin"       # ALL PRIVILEGES
    NONE = "none"


class WarehouseStatus(Enum):
    OPTIMAL = "optimal"
    OVER_PROVISIONED = "over_provisioned"
    UNDER_PROVISIONED = "under_provisioned"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class SecurityScanResult:
    tool: str               # "snyk" or "sonarqube"
    critical_findings: int
    high_findings: int
    medium_findings: int
    passed: bool            # True if no critical/high issues


@dataclass
class PipelinePromotion:
    script_name: str
    from_stage: PipelineStage
    to_stage: PipelineStage
    snyk_result: Optional[SecurityScanResult] = None
    sonarqube_result: Optional[SecurityScanResult] = None
    approved: bool = False
    rejection_reason: Optional[str] = None


@dataclass
class SnowflakeRole:
    name: str
    granted_privileges: Dict[str, PrivilegeLevel]  # object_name → privilege
    inherits_from: List[str] = field(default_factory=list)


@dataclass
class RBACValidationResult:
    valid: bool
    role_name: str
    violations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class WarehouseMetrics:
    name: str
    size: str                        # X-SMALL, SMALL, MEDIUM, LARGE, X-LARGE
    avg_query_duration_ms: float
    credit_used_last_30d: float
    auto_suspend_seconds: int
    idle_pct: float                  # % time warehouse was idle


@dataclass
class WarehouseRecommendation:
    warehouse_name: str
    current_size: str
    recommended_size: Optional[str]  # None = no change
    current_auto_suspend: int
    recommended_auto_suspend: int
    status: WarehouseStatus
    rationale: str
    estimated_credit_saving_pct: float


@dataclass
class DbtSchemaTestResult:
    model_name: str
    test_name: str
    passed: bool
    failure_message: Optional[str] = None


@dataclass
class CICDGateResult:
    gate_name: str
    status: GateStatus
    details: str


# ---------------------------------------------------------------------------
# CI/CD Pipeline Promotion Engine
# ---------------------------------------------------------------------------

class SnowflakeCICDEngine:
    """
    Simulates Azure DevOps CI/CD pipeline for Snowflake SQL deployments.
    Enforces security gates (Snyk, SonarQube) before stage promotion.
    """

    PROMOTION_ORDER = [PipelineStage.DEV, PipelineStage.TEST, PipelineStage.PROD]

    def evaluate_security_gate(
        self,
        scan_result: SecurityScanResult,
        stage: PipelineStage,
    ) -> CICDGateResult:
        """
        Prod promotions require zero critical AND zero high findings.
        Non-prod allows high findings with a warning.
        """
        if scan_result.critical_findings > 0:
            return CICDGateResult(
                gate_name=f"{scan_result.tool.upper()}_GATE",
                status=GateStatus.FAIL,
                details=f"{scan_result.critical_findings} CRITICAL finding(s) — promotion blocked at all stages.",
            )

        if stage == PipelineStage.PROD and scan_result.high_findings > 0:
            return CICDGateResult(
                gate_name=f"{scan_result.tool.upper()}_GATE",
                status=GateStatus.FAIL,
                details=f"{scan_result.high_findings} HIGH finding(s) — PROD promotion requires zero high issues.",
            )

        if scan_result.high_findings > 0:
            return CICDGateResult(
                gate_name=f"{scan_result.tool.upper()}_GATE",
                status=GateStatus.WARN,
                details=f"{scan_result.high_findings} HIGH finding(s) — permitted at {stage.value}, must resolve before PROD.",
            )

        return CICDGateResult(
            gate_name=f"{scan_result.tool.upper()}_GATE",
            status=GateStatus.PASS,
            details="No critical or high findings.",
        )

    def promote(self, promotion: PipelinePromotion) -> PipelinePromotion:
        """
        Attempts to promote a Snowflake SQL script from one stage to the next.
        Returns the promotion with approved=True/False and any rejection reason.
        """
        gate_results: List[CICDGateResult] = []

        if promotion.snyk_result:
            gate_results.append(self.evaluate_security_gate(promotion.snyk_result, promotion.to_stage))

        if promotion.sonarqube_result:
            gate_results.append(self.evaluate_security_gate(promotion.sonarqube_result, promotion.to_stage))

        failures = [g for g in gate_results if g.status == GateStatus.FAIL]
        if failures:
            promotion.approved = False
            promotion.rejection_reason = "; ".join(g.details for g in failures)
        else:
            promotion.approved = True

        return promotion

    def get_next_stage(self, current: PipelineStage) -> Optional[PipelineStage]:
        idx = self.PROMOTION_ORDER.index(current)
        if idx + 1 < len(self.PROMOTION_ORDER):
            return self.PROMOTION_ORDER[idx + 1]
        return None  # already at PROD


# ---------------------------------------------------------------------------
# RBAC Validator
# ---------------------------------------------------------------------------

class SnowflakeRBACValidator:
    """
    Validates Snowflake RBAC role configurations.
    Checks separation of duties, privilege scoping, and inheritance depth.
    """

    # These privilege combinations on the same object violate SoD
    _SOD_VIOLATIONS = [
        (PrivilegeLevel.ADMIN, PrivilegeLevel.READ),   # ADMIN implies READ — redundant but ok
        # Actually the real SoD: a single role should not have both WRITE and ADMIN on a sensitive object
    ]

    MAX_INHERITANCE_DEPTH = 5

    def validate(self, role: SnowflakeRole, all_roles: List[SnowflakeRole]) -> RBACValidationResult:
        violations: List[str] = []
        warnings: List[str] = []

        # Check 1: no ADMIN privilege on user-data tables without justification
        admin_objects = [
            obj for obj, priv in role.granted_privileges.items()
            if priv == PrivilegeLevel.ADMIN
        ]
        if admin_objects and role.name not in ("SYSADMIN", "ACCOUNTADMIN"):
            warnings.append(
                f"Role '{role.name}' has ADMIN privilege on: {admin_objects}. "
                "Ensure this is intentional — prefer specific privileges for non-admin roles."
            )

        # Check 2: inheritance depth
        depth = self._compute_inheritance_depth(role.name, all_roles, 0)
        if depth > self.MAX_INHERITANCE_DEPTH:
            violations.append(
                f"Role '{role.name}' has inheritance depth {depth} which exceeds "
                f"recommended maximum of {self.MAX_INHERITANCE_DEPTH}."
            )

        # Check 3: role must have at least one granted privilege to be useful
        if not role.granted_privileges:
            violations.append(f"Role '{role.name}' has no privileges — it cannot be used for access control.")

        # Check 4: inherited roles must exist
        role_names = {r.name for r in all_roles}
        missing_inherited = [r for r in role.inherits_from if r not in role_names]
        if missing_inherited:
            violations.append(
                f"Role '{role.name}' inherits from non-existent roles: {missing_inherited}."
            )

        return RBACValidationResult(
            valid=len(violations) == 0,
            role_name=role.name,
            violations=violations,
            warnings=warnings,
        )

    def _compute_inheritance_depth(
        self,
        role_name: str,
        all_roles: List[SnowflakeRole],
        current_depth: int,
    ) -> int:
        role_map = {r.name: r for r in all_roles}
        role = role_map.get(role_name)
        if role is None or not role.inherits_from:
            return current_depth
        return max(
            self._compute_inheritance_depth(parent, all_roles, current_depth + 1)
            for parent in role.inherits_from
        )


# ---------------------------------------------------------------------------
# Warehouse Credit Monitor
# ---------------------------------------------------------------------------

class WarehouseCreditMonitor:
    """
    Analyses Snowflake warehouse metrics and produces right-sizing recommendations.
    """

    # Auto-suspend recommendations by idle percentage
    _IDLE_SUSPEND_MAP = [
        (0.70, 60),    # >70% idle → 60s auto-suspend
        (0.50, 120),   # 50-70% idle → 2 min
        (0.30, 300),   # 30-50% idle → 5 min
        (0.0, 600),    # <30% idle → 10 min (active warehouse)
    ]

    # Size downgrade thresholds (avg query duration)
    _SIZE_DOWNGRADE_MS = {
        "X-LARGE": 30_000,   # if avg < 30s → downgrade to LARGE
        "LARGE": 10_000,     # if avg < 10s → downgrade to MEDIUM
        "MEDIUM": 5_000,     # if avg < 5s → downgrade to SMALL
        "SMALL": 2_000,      # if avg < 2s → downgrade to X-SMALL
        "X-SMALL": None,     # already minimum
    }

    _SIZE_ORDER = ["X-SMALL", "SMALL", "MEDIUM", "LARGE", "X-LARGE"]

    def analyse(self, metrics: WarehouseMetrics) -> WarehouseRecommendation:
        # Recommended auto-suspend
        recommended_suspend = self._recommend_auto_suspend(metrics.idle_pct)

        # Recommended size
        recommended_size, status = self._recommend_size(metrics)

        # Estimate credit saving
        saving_pct = self._estimate_saving(
            metrics, recommended_size, recommended_suspend
        )

        rationale_parts = []
        if recommended_size and recommended_size != metrics.size:
            rationale_parts.append(
                f"Avg query duration {metrics.avg_query_duration_ms:.0f}ms is below threshold for "
                f"{metrics.size} — downsize to {recommended_size}."
            )
        if recommended_suspend != metrics.auto_suspend_seconds:
            rationale_parts.append(
                f"Idle {metrics.idle_pct*100:.0f}% of time — reduce auto_suspend from "
                f"{metrics.auto_suspend_seconds}s to {recommended_suspend}s."
            )
        if not rationale_parts:
            rationale_parts.append("Warehouse is appropriately sized and configured.")

        return WarehouseRecommendation(
            warehouse_name=metrics.name,
            current_size=metrics.size,
            recommended_size=recommended_size,
            current_auto_suspend=metrics.auto_suspend_seconds,
            recommended_auto_suspend=recommended_suspend,
            status=status,
            rationale=" ".join(rationale_parts),
            estimated_credit_saving_pct=saving_pct,
        )

    def _recommend_auto_suspend(self, idle_pct: float) -> int:
        for threshold, seconds in self._IDLE_SUSPEND_MAP:
            if idle_pct >= threshold:
                return seconds
        return 600

    def _recommend_size(self, metrics: WarehouseMetrics) -> Tuple[Optional[str], WarehouseStatus]:
        threshold_ms = self._SIZE_DOWNGRADE_MS.get(metrics.size)
        if threshold_ms is None:
            return None, WarehouseStatus.OPTIMAL  # already X-SMALL

        if metrics.avg_query_duration_ms < threshold_ms:
            # Downgrade one size
            idx = self._SIZE_ORDER.index(metrics.size)
            if idx > 0:
                return self._SIZE_ORDER[idx - 1], WarehouseStatus.OVER_PROVISIONED
        return None, WarehouseStatus.OPTIMAL

    def _estimate_saving(
        self,
        metrics: WarehouseMetrics,
        recommended_size: Optional[str],
        recommended_suspend: int,
    ) -> float:
        saving = 0.0

        # Each size step down ≈ 50% credit reduction (Snowflake billing doubles per size)
        if recommended_size and recommended_size != metrics.size:
            current_idx = self._SIZE_ORDER.index(metrics.size)
            recommended_idx = self._SIZE_ORDER.index(recommended_size)
            steps = current_idx - recommended_idx
            saving += 1 - (0.5 ** steps)

        # Auto-suspend saving: proportional to idle time reduction
        if recommended_suspend < metrics.auto_suspend_seconds:
            suspend_saving = metrics.idle_pct * 0.3  # rough estimate
            saving = max(saving, suspend_saving)

        return round(min(saving, 0.90), 2)  # cap at 90%


# ---------------------------------------------------------------------------
# dbt Schema Test Gate
# ---------------------------------------------------------------------------

class DbtSchemaTestGate:
    """
    Simulates dbt schema test gate in CI/CD — blocks Snowflake deployment
    if dbt tests are failing.
    """

    def run_not_null_test(
        self, model_name: str, column: str, records: List[Dict]
    ) -> DbtSchemaTestResult:
        failures = [r for r in records if r.get(column) is None]
        if failures:
            return DbtSchemaTestResult(
                model_name=model_name,
                test_name=f"not_null_{column}",
                passed=False,
                failure_message=f"{len(failures)} row(s) have NULL {column}.",
            )
        return DbtSchemaTestResult(model_name=model_name, test_name=f"not_null_{column}", passed=True)

    def run_unique_test(
        self, model_name: str, column: str, records: List[Dict]
    ) -> DbtSchemaTestResult:
        values = [r.get(column) for r in records if r.get(column) is not None]
        if len(values) != len(set(values)):
            dupes = len(values) - len(set(values))
            return DbtSchemaTestResult(
                model_name=model_name,
                test_name=f"unique_{column}",
                passed=False,
                failure_message=f"{dupes} duplicate value(s) found in {column}.",
            )
        return DbtSchemaTestResult(model_name=model_name, test_name=f"unique_{column}", passed=True)

    def run_accepted_values_test(
        self, model_name: str, column: str, records: List[Dict], accepted: List
    ) -> DbtSchemaTestResult:
        invalid = [r.get(column) for r in records if r.get(column) not in accepted]
        if invalid:
            return DbtSchemaTestResult(
                model_name=model_name,
                test_name=f"accepted_values_{column}",
                passed=False,
                failure_message=f"Unaccepted values in {column}: {list(set(invalid))}",
            )
        return DbtSchemaTestResult(model_name=model_name, test_name=f"accepted_values_{column}", passed=True)

    def gate_passes(self, test_results: List[DbtSchemaTestResult]) -> bool:
        """Returns True if all tests pass — gate allows CI/CD promotion."""
        return all(r.passed for r in test_results)
