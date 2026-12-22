"""
Fail-closed in-toto / SLSA Provenance Verifier (Phase 5 WS5).

Strictly separates six independent verification properties:
  1. syntactic_valid      - valid JSON object & expected top-level shape
  2. semantic_valid       - supported statement type, predicateType, subject & builder fields
  3. digest_matched       - subject sha256 matches expected_artifact_sha256
  4. builder_trusted      - builder.id in explicit trusted_builders allowlist (default EMPTY!)
  5. signature_verified   - ALWAYS False for unsigned JSON statements (never fabricated!)
  6. overall_status       - 'invalid' | 'digest_mismatch' | 'untrusted_builder'
                            | 'unsigned_unverified' | 'verified'
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Collection

SUPPORTED_STATEMENT_TYPES = frozenset({
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v0.1",
})
SUPPORTED_PREDICATE_TYPES = frozenset({
    "https://slsa.dev/provenance/v1",
    "https://slsa.dev/provenance/v0.2",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_PROVENANCE_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class ProvenanceVerificationResult:
    syntactic_valid: bool
    semantic_valid: bool
    digest_matched: bool | None
    builder_trusted: bool
    signature_verified: bool
    overall_status: str
    statement_type: str | None
    predicate_type: str | None
    builder_id: str | None
    subject_names: tuple[str, ...]
    statement_sha256: str | None
    errors: tuple[str, ...]


def verify_provenance_statement(
    document: dict[str, Any] | str | bytes,
    *,
    expected_artifact_sha256: str | None = None,
    trusted_builders: Collection[str] = (),
) -> ProvenanceVerificationResult:
    """
    Validate an in-toto / SLSA provenance statement fail-closed.
    Default trusted_builders is EMPTY so unknown builders are never trusted implicitly.
    Unsigned statements always report signature_verified=False and never return 'verified'.
    """
    errors: list[str] = []

    if isinstance(document, (bytes, bytearray)):
        if len(document) > MAX_PROVENANCE_BYTES:
            return ProvenanceVerificationResult(
                False, False, None, False, False, "invalid", None, None, None, (), None,
                ("Provenance document exceeds 5 MiB limit",),
            )
        try:
            doc = json.loads(document.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ProvenanceVerificationResult(
                False, False, None, False, False, "invalid", None, None, None, (), None,
                (f"Malformed provenance JSON: {exc}",),
            )
    elif isinstance(document, str):
        if len(document.encode("utf-8")) > MAX_PROVENANCE_BYTES:
            return ProvenanceVerificationResult(
                False, False, None, False, False, "invalid", None, None, None, (), None,
                ("Provenance document exceeds 5 MiB limit",),
            )
        try:
            doc = json.loads(document)
        except json.JSONDecodeError as exc:
            return ProvenanceVerificationResult(
                False, False, None, False, False, "invalid", None, None, None, (), None,
                (f"Malformed provenance JSON: {exc}",),
            )
    elif isinstance(document, dict):
        doc = document
    else:
        return ProvenanceVerificationResult(
            False, False, None, False, False, "invalid", None, None, None, (), None,
            (f"Unsupported provenance input type: {type(document).__name__}",),
        )

    if not isinstance(doc, dict):
        return ProvenanceVerificationResult(
            False, False, None, False, False, "invalid", None, None, None, (), None,
            ("Provenance statement root must be a JSON object",),
        )

    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    stmt_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    stmt_type = doc.get("_type") if isinstance(doc.get("_type"), str) else None
    pred_type = doc.get("predicateType") if isinstance(doc.get("predicateType"), str) else None
    if stmt_type not in SUPPORTED_STATEMENT_TYPES:
        errors.append(f"Unsupported statement _type: {stmt_type!r}")
    if pred_type not in SUPPORTED_PREDICATE_TYPES:
        errors.append(f"Unsupported predicateType: {pred_type!r}")

    subjects = doc.get("subject")
    subject_names: list[str] = []
    subject_sha256s: list[str] = []
    if not isinstance(subjects, list) or not subjects:
        errors.append("Missing or empty 'subject' array")
    else:
        for idx, sub in enumerate(subjects):
            if not isinstance(sub, dict):
                errors.append(f"subject[{idx}] must be an object")
                continue
            name = sub.get("name")
            if not isinstance(name, str) or not name.strip():
                errors.append(f"subject[{idx}].name must be a non-empty string")
            else:
                subject_names.append(name.strip())
            digest = sub.get("digest")
            if not isinstance(digest, dict) or not isinstance(digest.get("sha256"), str):
                errors.append(f"subject[{idx}].digest.sha256 is required")
            else:
                val = digest["sha256"].strip().lower()
                if not _SHA256_RE.match(val):
                    errors.append(f"subject[{idx}].digest.sha256 is malformed")
                else:
                    subject_sha256s.append(val)

    predicate = doc.get("predicate")
    builder_id: str | None = None
    if not isinstance(predicate, dict):
        errors.append("Missing or invalid 'predicate' object")
    else:
        if pred_type == "https://slsa.dev/provenance/v1":
            run_details = predicate.get("runDetails")
            builder = run_details.get("builder") if isinstance(run_details, dict) else None
            build_def = predicate.get("buildDefinition")
            if not isinstance(build_def, dict):
                errors.append("SLSA v1.0 requires predicate.buildDefinition")
            if isinstance(builder, dict) and isinstance(builder.get("id"), str) and builder["id"].strip():
                builder_id = builder["id"].strip()
            else:
                errors.append("SLSA v1.0 requires predicate.runDetails.builder.id")
        elif pred_type == "https://slsa.dev/provenance/v0.2":
            builder = predicate.get("builder")
            if isinstance(builder, dict) and isinstance(builder.get("id"), str) and builder["id"].strip():
                builder_id = builder["id"].strip()
            else:
                errors.append("SLSA v0.2 requires predicate.builder.id")

    semantic_valid = len(errors) == 0

    digest_matched: bool | None = None
    if expected_artifact_sha256 is not None:
        exp = expected_artifact_sha256.strip().lower()
        if not _SHA256_RE.match(exp):
            digest_matched = False
            errors.append("expected_artifact_sha256 is not a valid 64-char hex digest")
        else:
            digest_matched = exp in subject_sha256s
            if not digest_matched:
                errors.append("Subject sha256 digest does not match expected artifact digest")

    trusted_set = {b.strip() for b in trusted_builders if isinstance(b, str) and b.strip()}
    builder_trusted = bool(builder_id and builder_id in trusted_set)

    # Unsigned JSON statements NEVER report signature_verified=True.
    signature_verified = False

    if not semantic_valid:
        overall = "invalid"
    elif digest_matched is False:
        overall = "digest_mismatch"
    elif not builder_trusted:
        overall = "untrusted_builder"
    else:
        overall = "unsigned_unverified"

    return ProvenanceVerificationResult(
        syntactic_valid=True,
        semantic_valid=semantic_valid,
        digest_matched=digest_matched,
        builder_trusted=builder_trusted,
        signature_verified=signature_verified,
        overall_status=overall,
        statement_type=stmt_type,
        predicate_type=pred_type,
        builder_id=builder_id,
        subject_names=tuple(sorted(set(subject_names))),
        statement_sha256=stmt_sha256,
        errors=tuple(errors),
    )
