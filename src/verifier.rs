//! HATS governance bundle verifier — implements all 20 verification checks.
//!
//! Each check has a unique ID (HATS-V-001 through HATS-V-020) matching
//! the specification in hats-governance-spec-v1.md Section 5.2.

use crate::types::*;
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Supported hash profiles.
const SUPPORTED_PROFILES: &[&str] = &["sha3-256", "blake3", "poseidon"];

/// Supported schema versions.
const SUPPORTED_VERSIONS: &[&str] = &["1.0.0"];

/// Verify a HATS governance bundle against all 20 checks.
pub fn verify(bundle: &GovernanceBundle) -> VerificationResult {
    let start = Instant::now();
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let total_checks = 20u32;

    // HATS-V-001: Schema version and profile recognized
    if !SUPPORTED_VERSIONS.contains(&bundle.schema_version.as_str()) {
        failures.push(CheckResult {
            check_id: "HATS-V-001".into(),
            node_id: None,
            reason: format!("Unsupported schema version: {}", bundle.schema_version),
        });
    }
    if !SUPPORTED_PROFILES.contains(&bundle.hash_profile.algorithm.as_str()) {
        failures.push(CheckResult {
            check_id: "HATS-V-001".into(),
            node_id: None,
            reason: format!("Unsupported hash profile: {}", bundle.hash_profile.algorithm),
        });
    }

    // Build node index
    let node_map: HashMap<&str, &GovernanceNode> = bundle
        .nodes
        .iter()
        .map(|n| (n.node_id.as_str(), n))
        .collect();

    // HATS-V-002: Valid node types (enforced by serde enum deserialization)
    // If we got here, all node types are valid.

    // HATS-V-003: Non-empty node_id
    for node in &bundle.nodes {
        if node.node_id.is_empty() {
            failures.push(CheckResult {
                check_id: "HATS-V-003".into(),
                node_id: Some(node.node_id.clone()),
                reason: "Empty node_id".into(),
            });
        }
    }

    // HATS-V-004: Unique node_ids
    {
        let mut seen = HashSet::new();
        for node in &bundle.nodes {
            if !seen.insert(&node.node_id) {
                failures.push(CheckResult {
                    check_id: "HATS-V-004".into(),
                    node_id: Some(node.node_id.clone()),
                    reason: format!("Duplicate node_id: {}", node.node_id),
                });
            }
        }
    }

    // HATS-V-005: All parent_refs resolve
    for node in &bundle.nodes {
        for parent in &node.parent_refs {
            if !node_map.contains_key(parent.as_str()) {
                failures.push(CheckResult {
                    check_id: "HATS-V-005".into(),
                    node_id: Some(node.node_id.clone()),
                    reason: format!("Parent reference '{}' not found in graph", parent),
                });
            }
        }
    }

    // HATS-V-006: No cycles (topological sort)
    {
        let has_cycle = detect_cycle(&bundle.nodes);
        if has_cycle {
            failures.push(CheckResult {
                check_id: "HATS-V-006".into(),
                node_id: None,
                reason: "Cycle detected in governance graph".into(),
            });
        }
    }

    // HATS-V-007: Exactly one genesis node
    {
        let genesis_nodes: Vec<_> = bundle
            .nodes
            .iter()
            .filter(|n| n.parent_refs.is_empty())
            .collect();
        if genesis_nodes.is_empty() {
            failures.push(CheckResult {
                check_id: "HATS-V-007".into(),
                node_id: None,
                reason: "No genesis node found (all nodes have parents)".into(),
            });
        } else if genesis_nodes.len() > 1 {
            failures.push(CheckResult {
                check_id: "HATS-V-007".into(),
                node_id: None,
                reason: format!("Multiple genesis nodes: {}", genesis_nodes.len()),
            });
        }
    }

    // HATS-V-008: All nodes share tenant_id
    for node in &bundle.nodes {
        if node.tenant_id != bundle.tenant_id {
            failures.push(CheckResult {
                check_id: "HATS-V-008".into(),
                node_id: Some(node.node_id.clone()),
                reason: format!(
                    "Node tenant_id '{}' does not match bundle tenant_id '{}'",
                    node.tenant_id, bundle.tenant_id
                ),
            });
        }
    }

    // HATS-V-009: Timestamp ordering
    for node in &bundle.nodes {
        for parent_id in &node.parent_refs {
            if let Some(parent) = node_map.get(parent_id.as_str()) {
                if node.timestamp_ms < parent.timestamp_ms {
                    failures.push(CheckResult {
                        check_id: "HATS-V-009".into(),
                        node_id: Some(node.node_id.clone()),
                        reason: format!(
                            "Timestamp {} is earlier than parent {} timestamp {}",
                            node.timestamp_ms, parent_id, parent.timestamp_ms
                        ),
                    });
                }
            }
        }
    }

    // HATS-V-010: Hash verification
    if bundle.hash_profile.algorithm == "sha3-256" {
        for node in &bundle.nodes {
            let computed = compute_node_hash(node, &bundle.hash_profile.domain_separator);
            if computed != node.canonical_hash {
                failures.push(CheckResult {
                    check_id: "HATS-V-010".into(),
                    node_id: Some(node.node_id.clone()),
                    reason: format!(
                        "Hash mismatch: declared {} but computed {}",
                        &node.canonical_hash[..16],
                        &computed[..16]
                    ),
                });
            }
        }
    }

    // HATS-V-011: Signature verification (structural check — actual crypto verification
    // requires the public key registry, which is implementation-specific)
    for node in &bundle.nodes {
        if node.signatures.is_empty() {
            failures.push(CheckResult {
                check_id: "HATS-V-011".into(),
                node_id: Some(node.node_id.clone()),
                reason: "No signatures on node".into(),
            });
        }
        for sig in &node.signatures {
            if sig.value.is_empty() || sig.algorithm.is_empty() || sig.public_key_id.is_empty() {
                failures.push(CheckResult {
                    check_id: "HATS-V-011".into(),
                    node_id: Some(node.node_id.clone()),
                    reason: "Incomplete signature (empty algorithm, key_id, or value)".into(),
                });
            }
        }
    }

    // HATS-V-012: Required payload fields
    for node in &bundle.nodes {
        let missing = check_required_payload_fields(node);
        if !missing.is_empty() {
            failures.push(CheckResult {
                check_id: "HATS-V-012".into(),
                node_id: Some(node.node_id.clone()),
                reason: format!("Missing required payload fields: {}", missing.join(", ")),
            });
        }
    }

    // HATS-V-013: Transcript version compatibility
    for node in &bundle.nodes {
        if node.transcript_version != bundle.transcript_version {
            // Major version mismatch
            failures.push(CheckResult {
                check_id: "HATS-V-013".into(),
                node_id: Some(node.node_id.clone()),
                reason: format!(
                    "Transcript version {} incompatible with bundle version {}",
                    node.transcript_version, bundle.transcript_version
                ),
            });
        }
    }

    // HATS-V-014 + V-015: Replay witnesses
    if let Some(witnesses) = &bundle.replay_witnesses {
        for witness in witnesses {
            if witness.computed_frame_hash != witness.expected_frame_hash {
                failures.push(CheckResult {
                    check_id: "HATS-V-014".into(),
                    node_id: None,
                    reason: format!(
                        "Replay witness {}: frame hash mismatch",
                        witness.witness_id
                    ),
                });
            }
            if witness.witness_signature.value.is_empty() {
                failures.push(CheckResult {
                    check_id: "HATS-V-015".into(),
                    node_id: None,
                    reason: format!(
                        "Replay witness {}: empty signature",
                        witness.witness_id
                    ),
                });
            }
        }
    }

    // HATS-V-016: Attestation hash non-empty
    for node in &bundle.nodes {
        if matches!(node.node_type, NodeType::Attestation) {
            if let Some(hash) = node.payload.get("attestation_hash") {
                if hash.as_str().map_or(true, |s| s.is_empty()) {
                    warnings.push(CheckResult {
                        check_id: "HATS-V-016".into(),
                        node_id: Some(node.node_id.clone()),
                        reason: "Empty attestation_hash".into(),
                    });
                }
            }
        }
    }

    // HATS-V-017: Governance epoch consistency (WARN)
    {
        let epochs: HashSet<_> = bundle
            .nodes
            .iter()
            .filter(|n| matches!(n.node_type, NodeType::Authority))
            .filter_map(|n| n.payload.get("governance_epoch")?.as_str())
            .collect();
        if epochs.len() > 1 {
            warnings.push(CheckResult {
                check_id: "HATS-V-017".into(),
                node_id: None,
                reason: format!("Multiple governance epochs in graph: {:?}", epochs),
            });
        }
    }

    // HATS-V-018: State transition with identical roots (WARN)
    for node in &bundle.nodes {
        if matches!(node.node_type, NodeType::StateTransition) {
            let before = node.payload.get("state_root_before").and_then(|v| v.as_str());
            let after = node.payload.get("state_root_after").and_then(|v| v.as_str());
            if before.is_some() && before == after {
                warnings.push(CheckResult {
                    check_id: "HATS-V-018".into(),
                    node_id: Some(node.node_id.clone()),
                    reason: "state_root_before equals state_root_after (no-op transition)".into(),
                });
            }
        }
    }

    // HATS-V-019: Enforcement trigger references
    for node in &bundle.nodes {
        if matches!(node.node_type, NodeType::Enforcement) {
            if let Some(trigger) = node.payload.get("trigger_node_id").and_then(|v| v.as_str()) {
                if !node_map.contains_key(trigger) {
                    failures.push(CheckResult {
                        check_id: "HATS-V-019".into(),
                        node_id: Some(node.node_id.clone()),
                        reason: format!("Enforcement trigger_node_id '{}' not found", trigger),
                    });
                }
            }
        }
    }

    // HATS-V-020: Negative authority proofs
    for node in &bundle.nodes {
        if matches!(node.node_type, NodeType::Authority) {
            if node.payload.get("negative_proof").and_then(|v| v.as_bool()) == Some(true) {
                if node
                    .payload
                    .get("impossibility_reason")
                    .and_then(|v| v.as_str())
                    .map_or(true, |s| s.is_empty())
                {
                    failures.push(CheckResult {
                        check_id: "HATS-V-020".into(),
                        node_id: Some(node.node_id.clone()),
                        reason: "Negative authority proof missing impossibility_reason".into(),
                    });
                }
            }
        }
    }

    // Compute graph metadata
    let graph_root = bundle
        .nodes
        .iter()
        .find(|n| n.parent_refs.is_empty())
        .map(|n| n.canonical_hash.clone());

    let merkle_root = compute_merkle_root(&bundle.nodes);

    let elapsed = start.elapsed();
    let checks_failed = failures.len() as u32;
    let checks_warned = warnings.len() as u32;
    let checks_passed = total_checks.saturating_sub(checks_failed);

    VerificationResult {
        valid: failures.is_empty(),
        checks_passed,
        checks_failed,
        checks_warned,
        failures,
        warnings,
        verification_timestamp_ms: chrono::Utc::now().timestamp_millis() as u64,
        verifier_id: "hats-verifier".into(),
        verifier_version: env!("CARGO_PKG_VERSION").into(),
        conformance_level: "level-1".into(),
        graph_root_hash: graph_root,
        replay_frame_hash: None,
        merkle_root: Some(merkle_root),
        node_count: Some(bundle.nodes.len() as u32),
        duration_us: Some(elapsed.as_micros() as u64),
    }
}

/// Compute the canonical hash of a node (HATS spec Section 2.4).
fn compute_node_hash(node: &GovernanceNode, domain_sep: &str) -> String {
    let node_type_str = serde_json::to_string(&node.node_type)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let parents = serde_json::to_string(&node.parent_refs).unwrap_or_default();
    let payload = canonical_json(&node.payload);

    let input = format!(
        "{}{}:{}:{}:{}:{}:{}:{}",
        domain_sep,
        node_type_str,
        node.node_id,
        node.timestamp_ms,
        node.tenant_id,
        node.transcript_version,
        parents,
        payload
    );

    let mut hasher = Sha3_256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Canonical JSON serialization (sorted keys, no whitespace).
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<_> = map.iter().collect();
            sorted.sort_by_key(|(k, _)| k.as_str());
            let entries: Vec<String> = sorted
                .iter()
                .map(|(k, v)| format!("\"{}\":{}", k, canonical_json(v)))
                .collect();
            format!("{{{}}}", entries.join(","))
        }
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        _ => serde_json::to_string(value).unwrap_or_default(),
    }
}

/// Detect cycles using DFS.
fn detect_cycle(nodes: &[GovernanceNode]) -> bool {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for node in nodes {
        for parent in &node.parent_refs {
            adj.entry(parent.as_str()).or_default().push(&node.node_id);
        }
    }

    let mut visited = HashSet::new();
    let mut in_stack = HashSet::new();

    fn dfs<'a>(
        node: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        visited: &mut HashSet<&'a str>,
        in_stack: &mut HashSet<&'a str>,
    ) -> bool {
        visited.insert(node);
        in_stack.insert(node);
        if let Some(children) = adj.get(node) {
            for child in children {
                if !visited.contains(child) {
                    if dfs(child, adj, visited, in_stack) {
                        return true;
                    }
                } else if in_stack.contains(child) {
                    return true;
                }
            }
        }
        in_stack.remove(node);
        false
    }

    for node in nodes {
        if !visited.contains(node.node_id.as_str()) {
            if dfs(&node.node_id, &adj, &mut visited, &mut in_stack) {
                return true;
            }
        }
    }
    false
}

/// Compute Merkle root of all node hashes in order.
fn compute_merkle_root(nodes: &[GovernanceNode]) -> String {
    if nodes.is_empty() {
        return "0".repeat(64);
    }
    let mut combined = String::new();
    for node in nodes {
        combined.push_str(&node.canonical_hash);
    }
    let mut hasher = Sha3_256::new();
    hasher.update(combined.as_bytes());
    hex::encode(hasher.finalize())
}

/// Check required payload fields per node type.
fn check_required_payload_fields(node: &GovernanceNode) -> Vec<String> {
    let payload = &node.payload;
    let mut missing = Vec::new();

    let required: &[&str] = match node.node_type {
        NodeType::Route => &["route_target", "route_reason", "input_hash"],
        NodeType::Policy => &[
            "policy_id",
            "policy_version",
            "policy_hash",
            "satisfied",
            "evaluation_dimensions",
        ],
        NodeType::Result => &[
            "computation_type",
            "input_hash",
            "output_hash",
            "engine_id",
            "engine_version",
        ],
        NodeType::StateTransition => &[
            "state_root_before",
            "state_root_after",
            "transition_type",
            "transition_reason",
        ],
        NodeType::Enforcement => &["action", "trigger_node_id", "enforcement_level", "target"],
        NodeType::Attestation => &[
            "attestation_hash",
            "receipt_hex",
            "attestation_format",
            "persistent_bytes",
        ],
        NodeType::Authority => &[
            "principal_id",
            "action_type",
            "authorized",
            "authority_scope",
            "governance_epoch",
        ],
        NodeType::Identity => &[
            "principal_id",
            "verification_type",
            "verified",
            "verification_method",
        ],
    };

    for field in required {
        if payload.get(*field).is_none() {
            missing.push(field.to_string());
        }
    }

    missing
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_vector(name: &str) -> GovernanceBundle {
        let path = format!(
            "{}/test-vectors/{}/bundle.json",
            env!("CARGO_MANIFEST_DIR").replace("/hats-verifier", ""),
            name
        );
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {}", path, e));
        serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("Failed to parse {}: {}", path, e))
    }

    fn load_expected(name: &str) -> serde_json::Value {
        let path = format!(
            "{}/test-vectors/{}/expected-result.json",
            env!("CARGO_MANIFEST_DIR").replace("/hats-verifier", ""),
            name
        );
        let content = std::fs::read_to_string(&path).unwrap();
        serde_json::from_str(&content).unwrap()
    }

    #[test]
    fn test_01_valid_minimal_bundle() {
        let bundle = load_vector("01-valid-minimal-bundle");
        let result = verify(&bundle);
        assert!(result.valid, "Expected valid but got: {:?}", result.failures);
    }

    #[test]
    fn test_02_valid_full_lineage() {
        let bundle = load_vector("02-valid-full-lineage");
        let result = verify(&bundle);
        assert!(result.valid, "Expected valid but got: {:?}", result.failures);
    }

    #[test]
    fn test_03_invalid_orphan_reference() {
        let bundle = load_vector("03-invalid-orphan-reference");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-005"));
    }

    #[test]
    fn test_04_invalid_cycle() {
        let bundle = load_vector("04-invalid-cycle");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-006"));
    }

    #[test]
    fn test_05_invalid_cross_tenant() {
        let bundle = load_vector("05-invalid-cross-tenant");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-008"));
    }

    #[test]
    fn test_06_invalid_mixed_transcript() {
        let bundle = load_vector("06-invalid-mixed-transcript");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-013"));
    }

    #[test]
    fn test_07_invalid_missing_lineage() {
        let bundle = load_vector("07-invalid-missing-lineage");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-012"));
    }

    #[test]
    fn test_08_invalid_timestamp_ordering() {
        let bundle = load_vector("08-invalid-timestamp-ordering");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-009"));
    }

    #[test]
    fn test_09_invalid_tampered_hash() {
        let bundle = load_vector("09-invalid-tampered-hash");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-010"));
    }

    #[test]
    fn test_10_invalid_unsupported_profile() {
        let bundle = load_vector("10-invalid-unsupported-profile");
        let result = verify(&bundle);
        assert!(!result.valid);
        assert!(result.failures.iter().any(|f| f.check_id == "HATS-V-001"));
    }

    #[test]
    fn test_11_valid_partial_replay() {
        let bundle = load_vector("11-valid-partial-replay");
        let result = verify(&bundle);
        assert!(result.valid, "Expected valid but got: {:?}", result.failures);
    }

    #[test]
    fn test_12_valid_enforcement_chain() {
        let bundle = load_vector("12-valid-enforcement-chain");
        let result = verify(&bundle);
        assert!(result.valid, "Expected valid but got: {:?}", result.failures);
    }
}
