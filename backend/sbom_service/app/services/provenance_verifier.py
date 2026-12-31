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

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Collection, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DSSE_IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"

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


@dataclass(frozen=True)
class DsseProvenanceResult:
    syntactic_valid: bool
    semantic_valid: bool
    digest_matched: bool | None
    signer_identity_verified: bool
    signature_verified: bool
    builder_trusted: bool
    overall_status: str
    keyid: str | None
    builder_id: str | None
    payload_sha256: str | None
    errors: tuple[str, ...]


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute canonical DSSEv1 Pre-Authentication Encoding (PAE)."""
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def _serialize_dict_bounded(obj: dict[str, Any], max_bytes: int, label: str) -> None:
    """Measure deterministic serialized UTF-8 byte length of a dict and fail closed."""
    try:
        raw = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} could not be deterministically serialized: {exc}") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"{label} exceeds 5 MiB limit")


def verify_dsse_provenance_envelope(
    envelope: dict[str, Any] | str | bytes,
    *,
    trusted_keys: Mapping[str, Ed25519PublicKey | bytes] | None = None,
    expected_artifact_sha256: str | None = None,
    trusted_builders: Collection[str] = (),
) -> DsseProvenanceResult:
    """
    Verify a DSSE-wrapped in-toto/SLSA provenance envelope using Ed25519.
    Default trusted_keys and trusted_builders are EMPTY (fail-closed).
    Never trusts keys or certificates embedded inside the envelope itself.
    Enforces a consistent 5 MiB serialized-byte limit across bytes, str, and dict inputs.
    """
    key_map = dict(trusted_keys) if trusted_keys else {}

    if isinstance(envelope, (bytes, bytearray)):
        if len(envelope) > MAX_PROVENANCE_BYTES:
            return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, ("Envelope exceeds 5 MiB",))
        try:
            env = json.loads(envelope.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, (f"Malformed DSSE JSON: {exc}",))
    elif isinstance(envelope, str):
        if len(envelope.encode("utf-8")) > MAX_PROVENANCE_BYTES:
            return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, ("Envelope exceeds 5 MiB",))
        try:
            env = json.loads(envelope)
        except json.JSONDecodeError as exc:
            return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, (f"Malformed DSSE JSON: {exc}",))
    elif isinstance(envelope, dict):
        try:
            _serialize_dict_bounded(envelope, MAX_PROVENANCE_BYTES, "Envelope")
        except ValueError as exc:
            return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, (str(exc),))
        env = envelope
    else:
        return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, ("Unsupported envelope type",))

    if not isinstance(env, dict):
        return DsseProvenanceResult(False, False, None, False, False, False, "invalid", None, None, None, ("DSSE envelope must be an object",))

    payload_type = env.get("payloadType")
    payload_b64 = env.get("payload")
    signatures = env.get("signatures")
    if payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE:
        return DsseProvenanceResult(True, False, None, False, False, False, "invalid", None, None, None, (f"Unsupported payloadType: {payload_type!r}",))
    if not isinstance(payload_b64, str) or not payload_b64:
        return DsseProvenanceResult(True, False, None, False, False, False, "invalid", None, None, None, ("Missing DSSE payload",))
    if not isinstance(signatures, list) or not signatures:
        return DsseProvenanceResult(True, False, None, False, False, False, "invalid", None, None, None, ("Missing DSSE signatures",))

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        return DsseProvenanceResult(True, False, None, False, False, False, "invalid", None, None, None, (f"Invalid base64 payload: {exc}",))

    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    pae = dsse_pae(payload_type, payload_bytes)

    trusted_key_matched = False
    sig_verified = False
    matched_keyid: str | None = None
    sig_errors: list[str] = []

    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        keyid = entry.get("keyid")
        sig_b64 = entry.get("sig")
        if not isinstance(keyid, str) or keyid not in key_map:
            sig_errors.append(f"Untrusted or missing keyid: {keyid!r}")
            continue
        trusted_key_matched = True
        matched_keyid = keyid
        if not isinstance(sig_b64, str) or not sig_b64:
            sig_errors.append(f"Missing signature bytes for keyid {keyid!r}")
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
        except Exception:
            sig_errors.append(f"Invalid base64 signature for keyid {keyid!r}")
            continue
        pub_raw = key_map[keyid]
        try:
            pub = (
                pub_raw
                if isinstance(pub_raw, Ed25519PublicKey)
                else Ed25519PublicKey.from_public_bytes(pub_raw)
            )
            pub.verify(sig_bytes, pae)
            sig_verified = True
            break
        except (InvalidSignature, ValueError):
            sig_errors.append(f"Invalid Ed25519 signature for keyid {keyid!r}")

    if not trusted_key_matched:
        return DsseProvenanceResult(
            True, False, None, False, False, False, "untrusted_signer",
            matched_keyid, None, payload_sha256, tuple(sig_errors),
        )
    if not sig_verified:
        return DsseProvenanceResult(
            True, False, None, False, False, False, "signature_invalid",
            matched_keyid, None, payload_sha256, tuple(sig_errors),
        )

    # Signature verified — now validate inner in-toto/SLSA statement
    inner = verify_provenance_statement(
        payload_bytes,
        expected_artifact_sha256=expected_artifact_sha256,
        trusted_builders=trusted_builders,
    )
    if not inner.semantic_valid:
        overall = "invalid"
    elif inner.digest_matched is False:
        overall = "digest_mismatch"
    elif not inner.builder_trusted:
        overall = "untrusted_builder"
    else:
        overall = "verified"

    return DsseProvenanceResult(
        syntactic_valid=True,
        semantic_valid=inner.semantic_valid,
        digest_matched=inner.digest_matched,
        signer_identity_verified=True,
        signature_verified=True,
        builder_trusted=inner.builder_trusted,
        overall_status=overall,
        keyid=matched_keyid,
        builder_id=inner.builder_id,
        payload_sha256=payload_sha256,
        errors=inner.errors,
    )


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
