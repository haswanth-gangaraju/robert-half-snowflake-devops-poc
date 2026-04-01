# Robert Half — Snowflake DevOps Platform POC

Demonstrates a production-grade Snowflake DevOps platform covering CI/CD pipeline promotion, RBAC governance, warehouse credit optimisation, and dbt schema test gating.

## What This POC Demonstrates

### CI/CD Pipeline Promotion Engine (`SnowflakeCICDEngine`)
- Security gate enforcement via Snyk and SonarQube scan results
- Stage-aware promotion rules: CRITICAL findings block all stages; HIGH findings block PROD only
- DEV → TEST → PROD promotion workflow with rejection reasons

### Snowflake RBAC Validator (`SnowflakeRBACValidator`)
- Validates role privilege scoping (ADMIN privilege warnings for non-admin roles)
- Inheritance depth enforcement (max 5 levels)
- Detects missing inherited roles (prevents ghost role references)
- Ensures roles have at least one privilege grant

### Warehouse Credit Monitor (`WarehouseCreditMonitor`)
- Analyses avg query duration against size thresholds to flag over-provisioned warehouses
- Recommends auto-suspend tuning based on idle percentage
- Estimates credit savings as a percentage (capped at 90%)

### dbt Schema Test Gate (`DbtSchemaTestGate`)
- Simulates dbt `not_null`, `unique`, and `accepted_values` tests in CI
- `gate_passes()` blocks deployment if any test fails

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

36 tests — all passing.

## Tech Stack

- Python 3.11 · pytest · Azure Pipelines
- Snowflake · dbt · Azure DevOps · Snyk · SonarQube
