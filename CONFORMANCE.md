# HATS Verifier Conformance

This document defines the conformance requirements for HATS governance bundle verifiers.


## Conformance Level

**Level 1 (Verifier)** -- deterministic replay of 20 verification checks with structured output.

A Level 1 conformant verifier:

1. Accepts a HATS governance bundle as input (JSON format per the bundle schema)
2. Executes all 20 checks (HATS-V-001 through HATS-V-020)
3. Produces a structured verification result with `valid`, `checks_passed`, `checks_failed`, `failures`, and `warnings` fields
4. Agrees with the reference implementation on pass/fail for all provided test vectors


## Vector Suite

The conformance test suite contains 12 vectors. Each vector is a directory containing `bundle.json` and `expected-result.json`.

| Vector | Name | Tests | Expected |
|--------|------|-------|----------|
| 01 | valid-minimal-bundle | Minimal valid 2-node graph (policy + result) | VALID |
| 02 | valid-full-lineage | Complete lineage with all required fields | VALID |
| 03 | invalid-orphan-reference | Parent ref points to non-existent node | INVALID (HATS-V-005) |
| 04 | invalid-cycle | Graph contains a cycle | INVALID (HATS-V-006) |
| 05 | invalid-cross-tenant | Node has different tenant_id than bundle | INVALID (HATS-V-008) |
| 06 | invalid-mixed-transcript | Node transcript_version differs from bundle | INVALID (HATS-V-013) |
| 07 | invalid-missing-lineage | Required payload fields missing | INVALID (HATS-V-012) |
| 08 | invalid-timestamp-ordering | Child timestamp earlier than parent | INVALID (HATS-V-009) |
| 09 | invalid-tampered-hash | Declared canonical_hash does not match recomputation | INVALID (HATS-V-010) |
| 10 | invalid-unsupported-profile | Hash profile algorithm not recognized | INVALID (HATS-V-001) |
| 11 | valid-partial-replay | Valid bundle with replay witness attestations | VALID |
| 12 | valid-enforcement-chain | Valid bundle with enforcement and authority nodes | VALID |


## Output Determinism

Two independent runs of the same verifier on the same bundle MUST produce identical values for:

- `valid` (boolean)
- `checks_passed` (integer)
- `checks_failed` (integer)
- `failures` (array of check results with check_id, node_id, and reason)
- `warnings` (array of check results with check_id, node_id, and reason)

The following fields MAY differ between runs:

- `verification_timestamp_ms` (wall-clock time of verification)
- `duration_us` (execution duration)


## Compatibility Expectations

For any two independent implementations processing the same bundle:

1. Both MUST agree on `valid` (true or false)
2. Both MUST agree on which `check_id` values appear in `failures`
3. Both MUST agree on which `node_id` is associated with each failure (when applicable)
4. Both MAY differ on `duration_us` and `verification_timestamp_ms`
5. Both MAY differ on the exact text of `reason` strings (the check_id is the normative identifier)

### Hash Recomputation (HATS-V-010)

Hash recomputation requires exact implementation of canonical JSON serialization:

- Object keys sorted lexicographically
- No whitespace between tokens
- Strings double-quoted with standard JSON escaping
- Booleans as `true`/`false`
- Numbers as JSON numbers (no trailing zeros for integers)
- Null as `null`
- Arrays and objects use compact notation: `[a,b]` and `{"k":v}`

The hash input format is:

```
{domain_separator}{node_type}:{node_id}:{timestamp_ms}:{tenant_id}:{transcript_version}:{parent_refs_json}:{canonical_payload_json}
```

Where:
- `domain_separator` is from the bundle's `hash_profile.domain_separator` (default: `HATS_NODE:`)
- `node_type` is the serde snake_case serialization of the node type enum
- `parent_refs_json` is the JSON array of parent IDs (e.g., `[]` or `["parent-id"]`)
- `canonical_payload_json` is the canonical JSON of the payload object


## How To Compare

Run the conformance suite:

```
hats conformance --vectors test-vectors/
```

Compare per-vector PASS/FAIL against the expected-result.json in each vector directory. An implementation passes conformance if and only if all 12 vectors produce the expected `valid` value.


## Compatibility Matrix

| Implementation | Language | Version | Conformance | Date |
|----------------|----------|---------|-------------|------|
| hats-verifier (reference) | Rust | 0.1.0 | 12/12 PASS | 2026-05-17 |
