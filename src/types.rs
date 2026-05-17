//! HATS governance types — language-agnostic wire format.
//!
//! These types map 1:1 to the JSON Schema definitions in
//! `schemas/hats-node-schema.json` and `schemas/hats-bundle-format.json`.

use serde::{Deserialize, Serialize};

/// The 8 governance node types defined in HATS spec Section 2.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    Route,
    Policy,
    Result,
    StateTransition,
    Enforcement,
    Attestation,
    Authority,
    Identity,
}

/// Digital signature over a node's canonical hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: String,
    pub public_key_id: String,
    pub value: String,
}

/// A single governance node in a HATS governance graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceNode {
    pub node_id: String,
    pub node_type: NodeType,
    pub timestamp_ms: u64,
    pub parent_refs: Vec<String>,
    pub tenant_id: String,
    #[serde(default)]
    pub tenant_id_hash: Option<String>,
    pub transcript_version: u32,
    pub payload: serde_json::Value,
    pub canonical_hash: String,
    pub signatures: Vec<Signature>,
    #[serde(default)]
    pub signer_key_id: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub extensions: Option<serde_json::Value>,
}

/// Hash profile declaration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashProfile {
    pub algorithm: String,
    #[serde(default = "default_domain_sep")]
    pub domain_separator: String,
}

fn default_domain_sep() -> String {
    "HATS_NODE:".to_string()
}

/// Signature profile declaration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureProfile {
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub multi_family: bool,
    #[serde(default = "default_true")]
    pub pq_required: bool,
}

fn default_true() -> bool {
    true
}

/// Replay witness attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayWitness {
    pub witness_id: String,
    pub graph_root_hash: String,
    pub target_timestamp_ms: u64,
    pub computed_frame_hash: String,
    pub expected_frame_hash: String,
    #[serde(rename = "match")]
    pub is_match: bool,
    pub witness_signature: Signature,
}

/// A complete HATS governance bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceBundle {
    pub schema_version: String,
    pub bundle_id: String,
    pub tenant_id: String,
    pub transcript_version: u32,
    pub hash_profile: HashProfile,
    #[serde(default)]
    pub signature_profile: Option<SignatureProfile>,
    pub nodes: Vec<GovernanceNode>,
    #[serde(default)]
    pub replay_witnesses: Option<Vec<ReplayWitness>>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub extensions: Option<serde_json::Value>,
}

/// A single verification check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub check_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub reason: String,
}

/// The output of a HATS-compliant verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub valid: bool,
    pub checks_passed: u32,
    pub checks_failed: u32,
    pub checks_warned: u32,
    pub failures: Vec<CheckResult>,
    pub warnings: Vec<CheckResult>,
    pub verification_timestamp_ms: u64,
    pub verifier_id: String,
    pub verifier_version: String,
    pub conformance_level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_root_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_frame_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u64>,
}
