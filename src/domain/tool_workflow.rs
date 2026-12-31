use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use crate::domain::api_spec::ApiSpecId;
use crate::domain::{response_path, template_shape};
use crate::infrastructure::errors::GatewayError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkflowId(pub Uuid);

impl WorkflowId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for WorkflowId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolWorkflow {
    pub id: WorkflowId,
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub api_spec_id: ApiSpecId,
    pub steps: Vec<WorkflowStep>,
    pub created_at: DateTime<Utc>,
    /// Tenant that owns this workflow. `None` = system-global (visible to all tenants).
    pub tenant_id: Option<String>,
}

impl ToolWorkflow {
    pub fn new(
        name: String,
        description: String,
        input_schema: serde_json::Value,
        api_spec_id: ApiSpecId,
        steps: Vec<WorkflowStep>,
    ) -> Result<Self, GatewayError> {
        if name.trim().is_empty() {
            return Err(GatewayError::Validation(
                "ToolWorkflow.name cannot be empty".to_string(),
            ));
        }
        if steps.is_empty() {
            return Err(GatewayError::Validation(
                "ToolWorkflow.steps cannot be empty".to_string(),
            ));
        }
        if input_schema.get("type").and_then(|v| v.as_str()) != Some("object") {
            return Err(GatewayError::Validation(
                "ToolWorkflow.input_schema must be a JSON schema object".to_string(),
            ));
        }
        check_steps(&steps)?;

        Ok(Self {
            id: WorkflowId::new(),
            name,
            description,
            input_schema,
            api_spec_id,
            steps,
            created_at: Utc::now(),
            tenant_id: None,
        })
    }
}

/// Whether every step's templates and extractors have a shape the gateway
/// takes ([`template_shape`], [`response_path`]). Asked when a workflow is
/// made, and again when a stored one runs.
pub fn check_steps(steps: &[WorkflowStep]) -> Result<(), GatewayError> {
    for step in steps {
        if let Some(why) = template_shape::refusal(&step.body_template) {
            return Err(GatewayError::Validation(format!(
                "step '{}': {why}",
                step.name
            )));
        }
        for (name, template) in &step.path_parameters {
            if let Some(why) = template_shape::refusal(template) {
                return Err(GatewayError::Validation(format!(
                    "step '{}', path parameter '{name}': {why}",
                    step.name
                )));
            }
        }
        for (key, path) in &step.extractors {
            if let Some(why) = response_path::refusal(path) {
                return Err(GatewayError::Validation(format!(
                    "step '{}', extractor '{key}': {why}",
                    step.name
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct WorkflowStep {
    pub name: String,
    pub operation_id: String,
    /// A Handlebars template for each parameter in the operation's path.
    #[serde(default)]
    pub path_parameters: HashMap<String, String>,
    pub body_template: String,
    pub extractors: HashMap<String, String>,
    pub on_error: StepErrorPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub enum StepErrorPolicy {
    AbortWorkflow,
    Continue,
    RetryN(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolWorkflowSummary {
    pub id: WorkflowId,
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ApiSpecId;

    #[test]
    fn a_workflow_is_held_to_the_shape_of_its_templates_and_paths() {
        let made = |template: &str, path: &str, parameter: &str| {
            ToolWorkflow::new(
                "name".to_string(),
                "desc".to_string(),
                serde_json::json!({"type":"object"}),
                ApiSpecId::new(),
                vec![WorkflowStep {
                    name: "first".to_string(),
                    operation_id: "items".to_string(),
                    path_parameters: HashMap::from([("id".to_string(), parameter.to_string())]),
                    body_template: template.to_string(),
                    extractors: HashMap::from([("id".to_string(), path.to_string())]),
                    on_error: StepErrorPolicy::AbortWorkflow,
                }],
            )
        };
        assert!(made(
            r#"{"id": "{{input.id}}"}"#,
            "$.items[0].id",
            "{{input.id}}"
        )
        .is_ok());
        for (template, path, parameter) in [
            ("{{> part}}", "$.id", "1"),
            ("{{#if a}}".repeat(33).as_str(), "$.id", "1"),
            ("{}", ".a".repeat(129).as_str(), "1"),
            ("{}", "$.items[?(@.a==@.b)]", "1"),
            ("{}", "$.id", "{{> part}}"),
        ] {
            let refused = made(template, path, parameter)
                .expect_err("refused")
                .to_string();
            assert!(refused.contains("step 'first'"), "{refused}");
        }
    }

    #[test]
    fn workflow_requires_non_empty_steps() {
        let result = ToolWorkflow::new(
            "name".to_string(),
            "desc".to_string(),
            serde_json::json!({"type":"object"}),
            ApiSpecId::new(),
            Vec::new(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn workflow_requires_object_schema() {
        let result = ToolWorkflow::new(
            "name".to_string(),
            "desc".to_string(),
            serde_json::json!({"type":"string"}),
            ApiSpecId::new(),
            vec![WorkflowStep {
                name: "s1".to_string(),
                operation_id: "op".to_string(),
                path_parameters: std::collections::HashMap::new(),
                body_template: "{}".to_string(),
                extractors: std::collections::HashMap::new(),
                on_error: StepErrorPolicy::AbortWorkflow,
            }],
        );
        assert!(result.is_err());
    }
}
