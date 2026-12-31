"""
MFAP-10 Production Readiness & Observability Regression Tests:
  - Correlation ID propagation into AuditJsonFormatter & persist_audit_event
  - Sensitive extra field redaction (token/secret/password/key/cert/proof/raw_sbom)
  - CI workflow Alembic head matches repository head (030)
  - Production Compose syntax/hardening sanity checks
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import patch

from shared.logging import AuditJsonFormatter, audit_log, reset_correlation_id, set_correlation_id

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_audit_formatter_propagates_correlation_id_and_redacts_secrets():
    fmt = AuditJsonFormatter(datefmt="%Y-%m-%dT%H:%M:%SZ")
    tok = set_correlation_id("corr-mfap10-test-001")
    try:
        rec = logging.LogRecord(
            name="verification_service.audit",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="test event",
            args=(),
            exc_info=None,
        )
        rec.audit_event = "certificate_issued"
        rec.outcome = "success"
        rec.audit_extra = {
            "share_token": "vref_secret_value",
            "db_password": "secret_password",
            "proof_bytes": "deadbeef",
            "depth_class": 5,
        }
        payload = json.loads(fmt.format(rec))
        assert payload["correlation_id"] == "corr-mfap10-test-001"
        assert payload["share_token"] == "[REDACTED]"
        assert payload["db_password"] == "[REDACTED]"
        assert payload["proof_bytes"] == "[REDACTED]"
        assert payload["depth_class"] == 5
    finally:
        reset_correlation_id(tok)


def test_audit_log_forwards_context_correlation_id_to_persist():
    tok = set_correlation_id("corr-mfap10-persist-002")
    try:
        with patch("shared.audit.persist_audit_event") as mock_persist:
            audit_log("zkp_service", "proof_job_created", "job queued")
            assert mock_persist.call_count == 1
            assert mock_persist.call_args.kwargs["correlation_id"] == "corr-mfap10-persist-002"
    finally:
        reset_correlation_id(tok)


def test_ci_workflow_targets_alembic_head_030():
    ci_txt = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--expected-alembic-head 030" in ci_txt
    assert "--expected-alembic-head 029" not in ci_txt


def test_prod_compose_includes_rotation_restart_and_healthchecks():
    dc = (REPO_ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    assert dc.count("max-size: \"10m\"") >= 8
    assert dc.count("restart: unless-stopped") >= 8
    assert dc.count("condition: service_healthy") >= 5
    assert "zkp_worker_tmp:/tmp" in dc
