//! Closed JSON-Schema validation for managed capability input — the native
//! twin of `foundation/security/closed-json-schema.ts`. Only the supported
//! keyword/type/format subset is accepted; `$ref`, network or file schema
//! references and unknown keywords fail at configuration/publication time,
//! never at task delivery. The walker normalizes an object AST for the
//! engine while the caller's original schema stays the published form.

use serde_json::Value;

use crate::error::{entry_error, Result};

const SUPPORTED_TYPES: &[&str] = &[
    "array", "boolean", "integer", "null", "number", "object", "string",
];
const SUPPORTED_FORMATS: &[&str] = &[
    "date",
    "date-time",
    "email",
    "hostname",
    "ipv4",
    "ipv6",
    "time",
    "uri",
    "url",
    "uuid",
];
const SUPPORTED_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "enum",
    "format",
    "items",
    "maximum",
    "maxItems",
    "maxLength",
    "maxProperties",
    "minimum",
    "minItems",
    "minLength",
    "minProperties",
    "not",
    "oneOf",
    "pattern",
    "properties",
    "required",
    "type",
    "uniqueItems",
];
const OBJECT_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "maxProperties",
    "minProperties",
    "properties",
    "required",
];
const ARRAY_KEYWORDS: &[&str] = &["items", "maxItems", "minItems", "uniqueItems"];
const STRING_KEYWORDS: &[&str] = &["format", "maxLength", "minLength", "pattern"];
const NUMBER_KEYWORDS: &[&str] = &["maximum", "minimum"];
const UNSAFE_PROPERTY_NAMES: &[&str] = &["__proto__", "constructor", "prototype"];

const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_SCHEMA_NODES: usize = 512;
const MAX_PROPERTIES_PER_SCHEMA: usize = 128;
const MAX_REQUIRED_FIELDS: usize = 128;
const MAX_ENUM_VALUES: usize = 128;
const MAX_COMBINATOR_BRANCHES: usize = 32;
const MAX_PATTERN_LENGTH: usize = 160;
const MAX_PROPERTY_NAME_LENGTH: usize = 256;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn schema_error(reason: &str) -> crate::error::EntryError {
    entry_error(
        "closed_json_schema_invalid",
        format!("The managed capability schema is invalid: {reason}"),
    )
}

struct Walker {
    nodes: usize,
}

/// Keyword-group inference: typed keywords imply an effective type when
/// none is declared. `number`/`integer` share one numeric group.
fn keyword_group(keyword: &str) -> Option<&'static str> {
    if OBJECT_KEYWORDS.contains(&keyword) {
        Some("object")
    } else if ARRAY_KEYWORDS.contains(&keyword) {
        Some("array")
    } else if STRING_KEYWORDS.contains(&keyword) {
        Some("string")
    } else if NUMBER_KEYWORDS.contains(&keyword) {
        Some("number")
    } else {
        None
    }
}

fn group_types(group: &str) -> &'static [&'static str] {
    match group {
        "object" => &["object"],
        "array" => &["array"],
        "string" => &["string"],
        // `integer` values satisfy numeric constraints — infer `number`.
        "number" => &["integer", "number"],
        _ => &[],
    }
}

impl Walker {
    /// Validate one schema node and return its normalized object form
    /// (inferred `type` inserted for the engine only). `allow_boolean` is
    /// true only for an `additionalProperties` position; `inherited` is
    /// the parent property-name set available to `required` checks inside
    /// combinator/`not` branches only.
    fn walk(
        &mut self,
        schema: &Value,
        depth: usize,
        allow_boolean: bool,
        inherited: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Value> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(schema_error("schema nesting exceeds the supported depth."));
        }
        self.nodes += 1;
        if self.nodes > MAX_SCHEMA_NODES {
            return Err(schema_error("schema exceeds the supported size."));
        }
        if schema.is_boolean() {
            if allow_boolean {
                return Ok(schema.clone());
            }
            return Err(schema_error(
                "boolean schema nodes are only supported as 'additionalProperties'.",
            ));
        }
        let object = schema
            .as_object()
            .ok_or_else(|| schema_error("schema nodes must be objects."))?;
        let mut normalized = object.clone();
        let empty = std::collections::BTreeSet::new();
        let inherited = inherited.unwrap_or(&empty);

        let mut declared: Option<Vec<String>> = None;
        for (keyword, value) in object {
            if !SUPPORTED_KEYWORDS.contains(&keyword.as_str()) {
                return Err(schema_error(&format!("unsupported keyword '{keyword}'.")));
            }
            match keyword.as_str() {
                "type" => {
                    // A string or a unique nonempty array of supported type
                    // names — declared unions are allowed.
                    let types = match value {
                        Value::String(name) => vec![name.clone()],
                        Value::Array(names) => {
                            if names.is_empty() {
                                return Err(schema_error("'type' arrays must be nonempty."));
                            }
                            let mut seen = std::collections::BTreeSet::new();
                            let mut out = Vec::new();
                            for name in names {
                                let name = name.as_str().ok_or_else(|| {
                                    schema_error("'type' entries must be strings.")
                                })?;
                                if !seen.insert(name.to_string()) {
                                    return Err(schema_error("'type' entries must be unique."));
                                }
                                out.push(name.to_string());
                            }
                            out
                        }
                        _ => {
                            return Err(schema_error(
                                "'type' must be a supported type name or array.",
                            ))
                        }
                    };
                    for name in &types {
                        if !SUPPORTED_TYPES.contains(&name.as_str()) {
                            return Err(schema_error(&format!("unsupported type '{name}'.")));
                        }
                    }
                    declared = Some(types);
                }
                "format" => {
                    let f = value
                        .as_str()
                        .ok_or_else(|| schema_error("'format' must be a supported format name."))?;
                    if !SUPPORTED_FORMATS.contains(&f) {
                        return Err(schema_error(&format!("unsupported format '{f}'.")));
                    }
                }
                "pattern" => {
                    let pattern = value
                        .as_str()
                        .ok_or_else(|| schema_error("'pattern' must be a string."))?;
                    if pattern.len() > MAX_PATTERN_LENGTH {
                        return Err(schema_error("'pattern' exceeds the supported length."));
                    }
                }
                "properties" => {
                    let properties = value
                        .as_object()
                        .ok_or_else(|| schema_error("'properties' must be an object."))?;
                    if properties.len() > MAX_PROPERTIES_PER_SCHEMA {
                        return Err(schema_error("'properties' exceeds the supported size."));
                    }
                    let mut out = serde_json::Map::new();
                    for (name, child) in properties {
                        if UNSAFE_PROPERTY_NAMES.contains(&name.as_str())
                            || name.len() > MAX_PROPERTY_NAME_LENGTH
                        {
                            return Err(schema_error("a property name is unsafe or too long."));
                        }
                        let child = self.walk(child, depth + 1, false, None)?;
                        out.insert(name.clone(), child);
                    }
                    normalized.insert("properties".to_string(), Value::Object(out));
                }
                "required" => {
                    let required = value
                        .as_array()
                        .ok_or_else(|| schema_error("'required' must be an array."))?;
                    if required.len() > MAX_REQUIRED_FIELDS {
                        return Err(schema_error("'required' exceeds the supported size."));
                    }
                    // Local `properties` replace the inherited set —
                    // including when local properties are empty.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    let mut seen = std::collections::BTreeSet::new();
                    for name in required {
                        let name = name
                            .as_str()
                            .ok_or_else(|| schema_error("'required' entries must be strings."))?;
                        if UNSAFE_PROPERTY_NAMES.contains(&name)
                            || name.len() > MAX_PROPERTY_NAME_LENGTH
                        {
                            return Err(schema_error("a required name is unsafe or too long."));
                        }
                        if !seen.insert(name.to_string()) {
                            return Err(schema_error("'required' entries must be unique."));
                        }
                        if !effective.contains(name) {
                            return Err(schema_error(
                                "'required' names must be declared properties.",
                            ));
                        }
                    }
                }
                "enum" => {
                    let variants = value
                        .as_array()
                        .ok_or_else(|| schema_error("'enum' must be an array."))?;
                    if variants.is_empty() || variants.len() > MAX_ENUM_VALUES {
                        return Err(schema_error("'enum' size is out of range."));
                    }
                    let mut seen = std::collections::BTreeSet::new();
                    for variant in variants {
                        if !seen.insert(canonical_json(variant)) {
                            return Err(schema_error("'enum' values must be unique."));
                        }
                    }
                }
                "uniqueItems" if !value.is_boolean() => {
                    return Err(schema_error("'uniqueItems' must be a boolean."));
                }
                "items" => {
                    // `items` children receive no inherited properties.
                    normalized.insert(keyword.clone(), self.walk(value, depth + 1, false, None)?);
                }
                "not" => {
                    // `not` is a combinator context — the current effective
                    // property set remains visible to its `required`.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    normalized.insert(
                        keyword.clone(),
                        self.walk(value, depth + 1, false, Some(&effective))?,
                    );
                }
                "additionalProperties" => {
                    normalized.insert(keyword.clone(), self.walk(value, depth + 1, true, None)?);
                }
                "allOf" | "anyOf" | "oneOf" => {
                    let branches = value
                        .as_array()
                        .ok_or_else(|| schema_error("combinator branches must be an array."))?;
                    if branches.is_empty() || branches.len() > MAX_COMBINATOR_BRANCHES {
                        return Err(schema_error("combinator branch count is out of range."));
                    }
                    // Combinator children receive the current effective
                    // property set: local `properties` replace the
                    // inherited set, otherwise the inherited set survives.
                    let effective: std::collections::BTreeSet<String> =
                        match object.get("properties") {
                            Some(value) => value
                                .as_object()
                                .ok_or_else(|| schema_error("'properties' must be an object."))?
                                .keys()
                                .cloned()
                                .collect(),
                            None => inherited.clone(),
                        };
                    let mut out = Vec::new();
                    for branch in branches {
                        out.push(self.walk(branch, depth + 1, false, Some(&effective))?);
                    }
                    normalized.insert(keyword.clone(), Value::Array(out));
                }
                "maxLength" | "minLength" | "maxItems" | "minItems" | "maxProperties"
                | "minProperties" => {
                    let size = value.as_u64().ok_or_else(|| {
                        schema_error("size keyword values must be non-negative integers.")
                    })?;
                    if size > MAX_SAFE_INTEGER {
                        return Err(schema_error(
                            "size keyword values exceed the safe-integer bound.",
                        ));
                    }
                }
                "maximum" | "minimum" => {
                    let number = value.as_f64().ok_or_else(|| {
                        schema_error("bound keyword values must be finite numbers.")
                    })?;
                    if !number.is_finite() {
                        return Err(schema_error("bound keyword values must be finite numbers."));
                    }
                }
                "const" => {}
                _ => {}
            }
        }

        // Ordered bounds: each minimum must not exceed its maximum.
        let pair_ok = |min: &str, max: &str, integer: bool| -> Result<bool> {
            let (Some(lo), Some(hi)) = (object.get(min), object.get(max)) else {
                return Ok(true);
            };
            let (lo, hi) = if integer {
                (lo.as_u64().map(|v| v as f64), hi.as_u64().map(|v| v as f64))
            } else {
                (lo.as_f64(), hi.as_f64())
            };
            match (lo, hi) {
                (Some(lo), Some(hi)) if lo <= hi => Ok(true),
                _ => Ok(false),
            }
        };
        for (lo, hi) in [
            ("minLength", "maxLength"),
            ("minItems", "maxItems"),
            ("minProperties", "maxProperties"),
        ] {
            if !pair_ok(lo, hi, true)? {
                return Err(schema_error("ordered bounds are violated."));
            }
        }
        if !pair_ok("minimum", "maximum", false)? {
            return Err(schema_error("ordered bounds are violated."));
        }

        // Effective type: declared types plus every inferred group. A
        // declared union must contain every inferred group — the closed
        // schema never leaves a typed keyword unconstrained.
        let mut inferred: Vec<&'static str> = Vec::new();
        for keyword in object.keys() {
            if let Some(group) = keyword_group(keyword) {
                if !inferred.contains(&group) {
                    inferred.push(group);
                }
            }
        }
        // Multiple inferred groups are valid only when a declared union
        // covers every one of them; undeclared multi-group inference is
        // incompatible.
        if inferred.len() > 1 {
            let covered = declared.as_ref().is_some_and(|types| {
                inferred.iter().all(|group| {
                    group_types(group)
                        .iter()
                        .any(|t| types.iter().any(|d| d == t))
                })
            });
            if !covered {
                return Err(schema_error("keywords imply incompatible value types."));
            }
        }
        match (&declared, inferred.first()) {
            (Some(types), Some(_)) => {
                // The declared union must cover EVERY inferred group; the
                // numeric group is satisfied by `integer` or `number`.
                for group in &inferred {
                    let covered = group_types(group)
                        .iter()
                        .any(|t| types.iter().any(|d| d == t));
                    if !covered {
                        return Err(schema_error(&format!(
                            "the declared type does not cover the '{group}' keywords."
                        )));
                    }
                }
            }
            (None, Some(group)) => {
                // Insert the inferred type into the normalized engine copy
                // only — the published schema stays as configured.
                let inserted = *group;
                normalized.insert("type".to_string(), Value::String(inserted.to_string()));
            }
            _ => {}
        }
        Ok(Value::Object(normalized))
    }
}

/// JSON-semantic canonical form for enum uniqueness: finite numbers
/// normalize (1 and 1.0 are equal) and object keys sort recursively.
fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n
            .as_f64()
            .map(|f| f.to_string())
            .unwrap_or_else(|| n.to_string()),
        Value::String(text) => serde_json::to_string(text).unwrap_or_default(),
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| {
                        format!(
                            "{}:{}",
                            serde_json::to_string(k.as_str()).unwrap_or_default(),
                            canonical_json(&map[*k])
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

/// Compiled closed schema: structural whitelist validation happened at
/// construction; enforcement uses the pinned jsonschema validator (built
/// without network/file $ref resolution).
pub struct CompiledManagedSchema {
    schema: Value,
    validator: jsonschema::Validator,
}

pub fn compile_managed_schema(schema: &Value) -> Result<CompiledManagedSchema> {
    // The root schema must be an object node — a bare boolean schema cannot
    // describe a capability input contract.
    if !schema.is_object() {
        return Err(schema_error("the root schema must be an object."));
    }
    let normalized = Walker { nodes: 0 }.walk(schema, 0, false, None)?;
    let validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .with_format("url", |value: &str| {
            url::Url::parse(value)
                .map(|parsed| matches!(parsed.scheme(), "http" | "https"))
                .unwrap_or(false)
        })
        .build(&normalized)
        .map_err(|_| schema_error("the schema does not compile."))?;
    Ok(CompiledManagedSchema {
        schema: schema.clone(),
        validator,
    })
}

impl CompiledManagedSchema {
    pub fn schema(&self) -> &Value {
        &self.schema
    }

    /// True when `input` satisfies the compiled closed schema.
    pub fn is_valid(&self, input: &Value) -> bool {
        self.validator.is_valid(input)
    }

    pub fn validate(&self, input: &Value) -> Result<()> {
        if self.is_valid(input) {
            return Ok(());
        }
        Err(entry_error(
            "managed_input_invalid",
            "The managed task input does not satisfy the configured schema.",
        ))
    }
}

/// Default capability input schema: a closed object accepting any named
/// fields — callers can never select executable/argv/cwd/env regardless.
pub fn default_object_schema() -> Value {
    serde_json::json!({ "type": "object" })
}

/// Returns true for signed evaluator/verifier capabilities whose closed
/// contract requires read-only remote-push-forbidden metadata alongside prompt.
pub fn is_evaluator_capability(capability_id: &str) -> bool {
    matches!(capability_id, "pa.evaluator.verify" | "pa.evaluator.review")
}

/// The closed input contract for Agent capabilities: `prompt` required,
/// `model`/`effort`/`resume` optional, nothing else.
pub fn agent_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["prompt"],
        "properties": {
            "prompt": { "type": "string" },
            "model": { "type": "string" },
            "effort": { "type": "string" },
            "resume": { "type": "string" },
        },
        "additionalProperties": false,
    })
}

/// The closed input contract for `pa.evaluator.verify` and `pa.evaluator.review`
/// capabilities, matching the Meshrix signed-dispatch edge validator.
pub fn evaluator_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["prompt", "readOnly", "pushPolicy", "evaluationRole", "projectKey", "candidates"],
        "properties": {
            "prompt": { "type": "string" },
            "model": { "type": "string" },
            "effort": { "type": "string" },
            "readOnly": { "type": "boolean", "const": true },
            "pushPolicy": { "type": "string", "const": "forbid_remote_push" },
            "evaluationRole": { "type": "string", "minLength": 1 },
            "projectKey": { "type": "string", "minLength": 1 },
            "candidates": {
                "type": "array",
                "items": { "type": "object" },
            },
        },
        "additionalProperties": false,
    })
}

/// Return the published closed input schema for an Agent capability.
pub fn agent_input_schema_for(capability_id: &str) -> Value {
    if is_evaluator_capability(capability_id) {
        evaluator_input_schema()
    } else {
        agent_input_schema()
    }
}

/// Validate Agent task input against the closed contract — no arbitrary
/// profile, path or environment selection.
pub fn validate_agent_input(input: &Value) -> Result<()> {
    validate_agent_input_for("pa.agent.dispatch", input)
}

/// Validate Agent task input against the closed contract for `capability_id`.
pub fn validate_agent_input_for(capability_id: &str, input: &Value) -> Result<()> {
    let schema = agent_input_schema_for(capability_id);
    let compiled = compile_managed_schema(&schema)?;
    compiled.validate(input).map_err(|_| {
        entry_error(
            "managed_input_invalid",
            if is_evaluator_capability(capability_id) {
                "The managed evaluator input must match the closed read-only verification schema."
            } else {
                "The managed Agent input must be an object with a string 'prompt' and optional 'model'/'effort'/'resume' strings."
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluator_input_schema_enforces_closed_read_only_contract() {
        let valid = serde_json::json!({
            "prompt": "Verify the candidate branch.",
            "readOnly": true,
            "pushPolicy": "forbid_remote_push",
            "evaluationRole": "verifier",
            "projectKey": "credential-lease",
            "candidates": [{"branch": "refactor/test"}],
        });
        assert!(validate_agent_input_for("pa.evaluator.verify", &valid).is_ok());

        let mut bad_ro = valid.clone();
        bad_ro["readOnly"] = serde_json::json!(false);
        assert!(validate_agent_input_for("pa.evaluator.verify", &bad_ro).is_err());

        let mut bad_push = valid.clone();
        bad_push["pushPolicy"] = serde_json::json!("allow");
        assert!(validate_agent_input_for("pa.evaluator.verify", &bad_push).is_err());

        let mut extra = valid.clone();
        extra["resume"] = serde_json::json!("sess_1");
        assert!(validate_agent_input_for("pa.evaluator.verify", &extra).is_err());
    }
}
