"""Phase 5 WS4 (MP73): GitHub Actions workflow security & headless CLI tests."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW_PATH = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
CLI_PATH = PROJECT_ROOT / "scripts" / "ci_verify_headless.py"
SHA_RE = re.compile(r"@[0-9a-f]{40}$")
_HAS_LOCAL_ACIR_TARGETS = (
    (PROJECT_ROOT / "MASTER_SEGMENT_32" / "segment_init_32" / "target" / "segment_init_32.json").is_file()
    and (PROJECT_ROOT / "V2_CIRCUITS" / "segment_init_v2_d5" / "target" / "segment_init_v2_d5.json").is_file()
)


def test_workflow_yaml_structure_and_least_privilege():
    assert WORKFLOW_PATH.is_file(), f"Missing workflow: {WORKFLOW_PATH}"
    data = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    # PyYAML parses top-level key `on` as boolean True
    triggers = data.get("on", data.get(True))
    assert isinstance(triggers, dict)
    assert "pull_request_target" not in triggers
    assert data.get("permissions") == {"contents": "read"}
    assert "concurrency" in data and data["concurrency"].get("cancel-in-progress") is True

    jobs = data.get("jobs", {})
    assert isinstance(jobs, dict) and jobs
    assert "dependency-audit" in jobs, "Blocking dependency-audit job missing"
    assert "static-security-check" in jobs, "Blocking static-security-check job missing"
    for job_name, job in jobs.items():
        assert job.get("continue-on-error") is not True, f"Job {job_name} must be blocking (no continue-on-error: true)"
        perms = job.get("permissions")
        if perms is not None:
            for scope, level in perms.items():
                assert level == "read", f"Job {job_name} has elevated permission {scope}={level}"
        for step in job.get("steps", []):
            assert step.get("continue-on-error") is not True, f"Step in {job_name} must be blocking"
            uses = step.get("uses")
            if uses is not None:
                assert SHA_RE.search(uses), f"Action not pinned to immutable 40-char SHA: {uses}"


def test_ast_static_security_checker_passes_repo_and_handles_lua_eval():
    proc = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "ci_static_security_check.py")],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK static_security_check findings=0" in proc.stdout

    # Import directly to verify detection & false-positive handling
    sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
    import ci_static_security_check as sec

    # Safe Redis Lua client.eval() must NOT be flagged
    assert sec.scan_source("res = client.eval(script, 1, key)", "safe.py") == []
    # Safe yaml.safe_load / SafeLoader must NOT be flagged
    assert sec.scan_source("yaml.load(data, Loader=yaml.SafeLoader)", "safe.py") == []
    # Dangerous patterns MUST be flagged
    assert sec.scan_source("eval('1+1')", "bad.py")
    assert sec.scan_source("subprocess.run('ls', shell=True)", "bad.py")
    assert sec.scan_source("pickle.loads(data)", "bad.py")
    assert sec.scan_source("yaml.load(data)", "bad.py")
    assert sec.scan_source("requests.get(url, verify=False)", "bad.py")


def test_headless_cli_passes_manifest_and_dispatch_checks():
    proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--expected-alembic-head", "028"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK alembic_head=028" in proc.stdout
    assert "OK v2_manifest_digest=14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9" in proc.stdout
    assert "OK version_dispatch check_hashes=False" in proc.stdout


@pytest.mark.skipif(
    not _HAS_LOCAL_ACIR_TARGETS,
    reason="Gitignored target/ ACIR/VK artifacts are not present in clean hosted checkout",
)
def test_headless_cli_passes_with_on_disk_hashes():
    proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--expected-alembic-head", "028", "--check-hashes"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK alembic_head=028" in proc.stdout
    assert "OK v2_manifest_digest=14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9" in proc.stdout
    assert "OK version_dispatch check_hashes=True" in proc.stdout


def test_headless_cli_fails_closed_on_wrong_alembic_head():
    proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--expected-alembic-head", "999"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "FAIL" in proc.stderr
