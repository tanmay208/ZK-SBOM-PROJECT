"""
Headless CI/CD Verification CLI (Phase 5 WS4 / MP73).

Reuses existing repository modules without duplicating cryptographic logic:
  - shared.crypto.v2_manifest.validate_v2_artifact_manifest
  - shared.crypto.version_dispatch.{resolve_circuit_spec, validate_protocol_version, validate_proof_for_spec}
  - alembic.config.Config / alembic.script.ScriptDirectory (repository head check only; never touches any DB)

Exit codes:
  0  All requested checks passed.
  1  One or more checks failed (fail-closed).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from alembic.config import Config
from alembic.script import ScriptDirectory

from shared.crypto.v2_manifest import validate_v2_artifact_manifest
from shared.crypto.version_dispatch import (
    CrossVersionError,
    UntrustedArtifactPathError,
    VersionDispatchError,
    resolve_circuit_spec,
    validate_proof_for_spec,
    validate_protocol_version,
)

EXPECTED_V2_SEGMENTS = frozenset({
    "segment_init_v2_d5",
    "segment_init_v2_d7",
    "segment_init_v2_d10",
    "segment_init_v2_d12",
    "segment_mid_v2",
    "segment_final_v2",
})


def check_alembic_head(expected_head: str) -> str:
    ini_path = BACKEND_DIR / "alembic.ini"
    if not ini_path.is_file():
        raise RuntimeError(f"Missing Alembic config: {ini_path}")
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    if len(heads) != 1:
        raise RuntimeError(f"Expected single Alembic head, found {len(heads)}: {heads}")
    if heads[0] != expected_head:
        raise RuntimeError(f"Repository Alembic head mismatch: expected {expected_head!r}, got {heads[0]!r}")
    return heads[0]


def check_v2_manifest() -> dict:
    manifest_path = PROJECT_ROOT / "V2_CIRCUITS" / "v2_manifest.json"
    if not manifest_path.is_file():
        raise RuntimeError(f"Missing V2 manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_v2_artifact_manifest(manifest)
    seg_ids = [a.get("segment_id") for a in manifest.get("artifacts", [])]
    if set(seg_ids) != EXPECTED_V2_SEGMENTS or len(seg_ids) != len(EXPECTED_V2_SEGMENTS):
        raise RuntimeError(f"V2 manifest segment set mismatch: {seg_ids}")
    return manifest


def check_version_dispatch(*, verify_hashes: bool) -> None:
    # V1 specs
    v1_init = resolve_circuit_spec(
        protocol_version="1.0",
        segment_role="init",
        public_input_schema_version="v1",
        project_root=PROJECT_ROOT,
        verify_hashes=verify_hashes,
    )
    resolve_circuit_spec(
        protocol_version="1.0",
        segment_role="mid",
        public_input_schema_version="v1",
        project_root=PROJECT_ROOT,
        verify_hashes=verify_hashes,
    )
    resolve_circuit_spec(
        protocol_version="1.0",
        segment_role="final",
        public_input_schema_version="v1",
        project_root=PROJECT_ROOT,
        verify_hashes=verify_hashes,
    )

    # V2 specs
    v2_d5 = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="init",
        depth_class=5,
        public_input_schema_version="v2",
        project_root=PROJECT_ROOT,
        verify_hashes=verify_hashes,
    )
    for d in (7, 10, 12):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=d,
            public_input_schema_version="v2",
            project_root=PROJECT_ROOT,
            verify_hashes=verify_hashes,
        )
    for role in ("mid", "final"):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role=role,
            public_input_schema_version="v2",
            project_root=PROJECT_ROOT,
            verify_hashes=verify_hashes,
        )

    # Negative cross-version & untrusted-path checks
    for bad_ver in (None, "", "3.0"):
        try:
            validate_protocol_version(bad_ver)
            raise RuntimeError(f"Expected bad version {bad_ver!r} to be rejected")
        except VersionDispatchError:
            pass

    try:
        validate_proof_for_spec(
            v1_init,
            b"\x01" * v1_init.expected_proof_bytes,
            proof_protocol_version="1.0",
            vk_protocol_version="2.0",
            vk_sha256=v2_d5.vk_sha256,
        )
        raise RuntimeError("Expected cross-version V1/V2 VK check to fail")
    except CrossVersionError:
        pass

    try:
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=5,
            override_path="../escape",
            project_root=PROJECT_ROOT,
        )
        raise RuntimeError("Expected untrusted override_path to be rejected")
    except UntrustedArtifactPathError:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Headless CI/CD verification for ZK-SBOM Verify")
    parser.add_argument("--expected-alembic-head", default="028", help="Expected repository Alembic head revision")
    parser.add_argument(
        "--check-hashes",
        action="store_true",
        help="Verify on-disk SHA-256 hashes of V1 and V2 ACIR/VK files",
    )
    parser.add_argument(
        "--skip-manifest",
        action="store_true",
        help="Skip V2 manifest check only when explicitly requested",
    )
    args = parser.parse_args(argv)

    try:
        head = check_alembic_head(args.expected_alembic_head)
        print(f"OK alembic_head={head}")
        if not args.skip_manifest:
            manifest = check_v2_manifest()
            print(f"OK v2_manifest_digest={manifest['manifest_digest']} segments={len(manifest['artifacts'])}")
        check_version_dispatch(verify_hashes=args.check_hashes)
        print(f"OK version_dispatch check_hashes={args.check_hashes}")
        return 0
    except Exception as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
