"""
Dedicated V2 cryptographic proof verification helper (mirrors legacy_acir.py pattern).

Executes Barretenberg 0.46.1 verification against the manifest-pinned V2 VK and
read-only CRS mount for an explicitly dispatched V2 segment proof file.
"""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

from shared.crypto.version_dispatch import DispatchedCircuitSpec

logger = logging.getLogger(__name__)


def verify_v2_segment_proof(
    spec: DispatchedCircuitSpec,
    proof_path: Path,
    *,
    timeout_seconds: int = 120,
) -> str:
    """
    Cryptographically verify a manifest-validated V2 segment proof file.
    Returns one of: 'verified', 'cryptographic_false', 'environment_failure', 'runtime_failure'.
    """
    bb_bin = Path(os.environ.get("V2_BB_BIN", "/opt/bb/bb"))
    circuits_dir = Path(os.environ.get("V2_CIRCUITS_DIR", "/V2_CIRCUITS"))
    crs_dir = (
        Path(os.environ.get("V2_INIT_CRS_DIR", "/opt/bb-crs/init"))
        if spec.segment_role == "init"
        else Path(os.environ.get("V2_SEGMENT_CRS_DIR", "/opt/bb-crs/segment"))
    )
    vk_path = circuits_dir / spec.segment_id / "target" / "vk"
    if not bb_bin.is_file() or not vk_path.is_file() or not (crs_dir / "bn254_g1.dat").is_file():
        logger.error("V2 verification toolchain/VK/CRS missing for segment %s", spec.segment_id)
        return "environment_failure"

    try:
        proc = subprocess.run(
            [str(bb_bin), "verify", "-v", "-c", str(crs_dir), "-k", str(vk_path), "-p", str(proof_path)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        logger.error("V2 verifier timed out for segment %s", spec.segment_id)
        return "runtime_failure"
    except OSError as exc:
        logger.error("V2 verifier execution error for segment %s: %s", spec.segment_id, exc)
        return "environment_failure"

    combined_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0 or "verified: 1" not in combined_out:
        logger.error("V2 verifier rejected proof for segment %s (rc=%s)", spec.segment_id, proc.returncode)
        return "cryptographic_false"

    return "verified"
