# HATS Verifier -- Independent Governance Bundle Verification

HATS is a publicly available technical conformance standard for continuous AI trustworthiness; certification under HATS provides independently verifiable evidence that a system satisfies the standard's defined controls.

The `hats` CLI verifier performs 20 deterministic verification checks against any HATS governance bundle, producing structured pass/fail output suitable for both human review and automated pipelines.

This is the first public proof that H33 is building standards-grade infrastructure, not just claiming it.


## Install

From crates.io:

```
cargo install hats-verifier
```

From GitHub releases (prebuilt binaries for Linux x86_64, Linux aarch64, macOS x86_64, macOS aarch64):

```
# Download the appropriate binary for your platform
curl -L https://github.com/H33ai-postquantum/hats-verifier/releases/latest/download/hats-aarch64-apple-darwin.tar.gz | tar xz
chmod +x hats
sudo mv hats /usr/local/bin/
```


## Usage

Verify a governance bundle (human-readable output):

```
hats verify bundle.json
```

Machine-readable JSON output:

```
hats verify bundle.json --format json
```

Save result to file:

```
hats verify bundle.json --format json --output result.json
```

Run conformance test suite:

```
hats conformance --vectors test-vectors/
```

Show verifier info:

```
hats info
```


## What HATS Verifies

The verifier executes 20 checks (HATS-V-001 through HATS-V-020), grouped by category:

### Structural

- HATS-V-001: Schema version and hash profile recognized
- HATS-V-002: All node types are valid (route, policy, result, state_transition, enforcement, attestation, authority, identity)
- HATS-V-003: Non-empty node IDs
- HATS-V-004: Unique node IDs (no duplicates)
- HATS-V-005: All parent references resolve to existing nodes
- HATS-V-006: Acyclicity (no cycles in governance graph via topological sort)
- HATS-V-007: Exactly one genesis node (single root)
- HATS-V-008: Tenant isolation (all nodes share the bundle tenant_id)

### Temporal

- HATS-V-009: Timestamp ordering (child timestamp >= parent timestamp)
- HATS-V-013: Transcript version compatibility across all nodes

### Cryptographic

- HATS-V-010: Canonical hash recomputation (SHA3-256 over domain-separated input)
- HATS-V-011: Signature presence and structural completeness

### Semantic

- HATS-V-012: Required payload fields present per node type
- HATS-V-014: Replay witness frame hash integrity
- HATS-V-015: Replay witness signature presence
- HATS-V-016: Attestation hash completeness

### Governance

- HATS-V-017: Governance epoch consistency across authority nodes
- HATS-V-018: State transition validity (before != after)
- HATS-V-019: Enforcement trigger node references resolve
- HATS-V-020: Negative authority proofs include impossibility reason


## Output Examples

### Valid bundle

```
  VALID -- All checks passed

  Bundle:     examples/valid-bundle.json
  Nodes:      3
  Checks:     20 passed, 0 failed, 0 warned
  Graph root: bab05822bf692618
  Merkle:     057b8fc0de73d3e6
  Duration:   42us
```

### Invalid bundle (tampered hash)

```
  INVALID -- Verification failed

  Bundle:     examples/invalid-bundle.json
  Nodes:      3
  Checks:     19 passed, 1 failed, 0 warned
  Graph root: bab05822bf692618
  Merkle:     057b8fc0de73d3e6
  Duration:   38us

  Failures:
    HATS-V-010 [result-001] Hash mismatch: declared 0000000000000000 but computed 2546292f993ddbb3
```


## Trust Model -- What This Proves / Does Not Prove

### PROVES

- Structural integrity of the governance graph (DAG properties, uniqueness, resolution)
- Hash consistency (canonical hash recomputation matches declared hashes)
- Temporal ordering (children never precede parents)
- Reference resolution (all parent_refs and trigger_node_ids point to real nodes)
- Replay determinism (witness frame hashes match expected values)
- Conformance to the HATS specification (all 20 checks per Section 5.2)

### DOES NOT PROVE

- Cryptographic signature validity (requires access to the public key registry)
- Semantic correctness of payload content (the verifier checks structure, not meaning)
- Real-world truthfulness of claims made in payload fields
- Identity of signers (public_key_id is checked for presence, not resolved)


## Conformance

See [CONFORMANCE.md](CONFORMANCE.md) for the full conformance specification, test vector details, and compatibility requirements for independent implementations.


## Specification

The HATS governance specification is published at https://h33.ai/standard/


## License

Apache-2.0

Copyright 2026 H33.ai, Inc.
