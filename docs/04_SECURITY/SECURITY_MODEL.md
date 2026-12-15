# Security Model

## Principals and boundaries

The application enforces consolidated three-role RBAC (`vendor`, `buyer`, `admin`), public certificate validation, and administrator policy/snapshot governance (with legacy `auditor` and `trusted_importer` decommissioned). Frontend route/role checks improve navigation but do not enforce authorization; API authorization, PostgreSQL `ENABLE + FORCE RLS`, and resource ownership are authoritative.

## Authentication and secrets

The frontend keeps its bearer access token in module memory rather than browser persistent storage (`frontend/src/api/authTransport.ts`). The API client attaches it to authenticated requests. Public certificate validation opts out of bearer transport. Backend startup configuration requires database connectivity values and strong, distinct JWT and certificate secrets; secret values must never be logged or committed. A placeholder-only [.env.local_dev.example](../../.env.local_dev.example) documents local variable names.

## Tenant and resource authorization

Private SBOM, proof-job, verification, and certificate resources are subject to backend authentication, tenant ownership checks, and PostgreSQL RLS. Public certificate validation is a deliberately narrower contract. Do not treat frontend hiding, unguessable identifiers, or public validation as authorization for private retrieval. See [SECURITY_ARCHITECTURE.md](../../MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md) and [SECURITY_RULES.md](../../MASTER_PROJECT_CONTEXT/project_context/SECURITY_RULES.md) for authoritative security invariants.

## Cryptographic assurance boundary

Application verification checks the proof and context the backend receives. A commitment or proof does not guarantee the source SBOM or vulnerability feed was complete, correctly curated, or current. The application cannot infer more than the encoded statement and authoritative persisted state support.

## Network and deployment boundary

Repository nginx is HTTP-only and internal to the Compose network, with no host-published port in the checked-in Compose file. This does not prove a future deployment's network configuration. External HTTPS/TLS, firewall controls, origin isolation, and public reachability are Stage23 responsibilities; see [deployment boundary](../11_OPERATIONS/DEPLOYMENT_TLS_BOUNDARY.md).

## Limits

This is a concise summary, not a security certification. It does not claim exhaustive penetration testing, formal verification of the full application, or production readiness. Consult [SECURITY_ARCHITECTURE.md](../../MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md) and [SECURITY_RULES.md](../../MASTER_PROJECT_CONTEXT/project_context/SECURITY_RULES.md) for current controls and threat coverage.
