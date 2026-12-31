//! Whose a registration is, and what an operator may do with it.
//!
//! An operator token carries the tenant it acts for (`tenant_id`), or none:
//! the system operator. A registration (spec, workflow, CLI tool, security
//! context, SEAL session) belongs to a tenant, or to none: a global one, which
//! every tenant sees.
//!
//! - **Read** by id or by name what the caller's list would show: its own
//!   tenant's and the global ones; a caller with no tenant, the global ones.
//!   Anything else is answered as absent (404), so an id or a name reveals
//!   nothing across tenants.
//! - **Change** (update, delete) only what the caller owns. A tenant's
//!   operator may read a global registration but not change it (403); only
//!   the system operator writes global registrations.
//! - **Claim** a name or id to create under it only when it is free or the
//!   caller already owns it. A global one is refused as forbidden (403).
//!   Names are per tenant: a name resolves to the caller's tenant's own
//!   registration, else the global one, never another tenant's, so a name
//!   another tenant holds is simply free. Only a SEAL session's execution id
//!   is shared across tenants, and one another tenant holds is refused as
//!   taken (409).
//!
//! SEAL sessions differ in one point, as their list does: the system operator
//! reaches every session, whoever owns it.

use crate::domain::{ApiSpecId, WorkflowStep};
use crate::infrastructure::errors::GatewayError;
use crate::presentation::state::AppState;

/// How far a caller reaches a registration owned by `owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Not the caller's to see.
    None,
    /// The caller sees it but may not change it: a global registration, to a
    /// tenant's operator.
    Read,
    /// The caller's own.
    Own,
}

/// The reach of `caller` over a spec, workflow, CLI tool or security context
/// owned by `owner`.
pub fn reach(caller: Option<&str>, owner: Option<&str>) -> Reach {
    match (caller, owner) {
        (caller, owner) if caller == owner => Reach::Own,
        (Some(_), None) => Reach::Read,
        _ => Reach::None,
    }
}

/// The reach of `caller` over a SEAL session owned by `owner`: as [`reach`],
/// except that the system operator reaches every session.
pub fn session_reach(caller: Option<&str>, owner: Option<&str>) -> Reach {
    match caller {
        None => Reach::Own,
        Some(_) => reach(caller, owner),
    }
}

/// `found`, if the caller may read it; otherwise not found, as if absent.
pub fn read<T>(
    found: Option<T>,
    reach_of: impl Fn(&T) -> Reach,
    what: &str,
) -> Result<T, GatewayError> {
    found
        .filter(|item| reach_of(item) != Reach::None)
        .ok_or_else(|| GatewayError::NotFound(format!("{what} not found")))
}

/// `found`, if the caller may change it: not found when it is absent or not
/// the caller's to see, forbidden when the caller only reads it.
pub fn change<T>(
    found: Option<T>,
    reach_of: impl Fn(&T) -> Reach,
    what: &str,
) -> Result<T, GatewayError> {
    let item = read(found, &reach_of, what)?;
    match reach_of(&item) {
        Reach::Own => Ok(item),
        _ => Err(GatewayError::Forbidden),
    }
}

/// Whether the caller may create under a name or id where `existing` stands:
/// free, or the caller's own, it may; another tenant's is taken (409); a
/// global one it only reads is forbidden (403).
pub fn claim<T>(
    existing: Option<&T>,
    reach_of: impl Fn(&T) -> Reach,
    what: &str,
) -> Result<(), GatewayError> {
    match existing.map(reach_of) {
        None | Some(Reach::Own) => Ok(()),
        Some(Reach::Read) => Err(GatewayError::Forbidden),
        Some(Reach::None) => Err(GatewayError::Conflict(format!("{what} name taken"))),
    }
}

/// A workflow's spec must be one the caller can read, and hold every
/// operation the workflow's steps name, and each step a value for every
/// parameter in its operation's path. A spec the caller cannot read is
/// answered as an absent one.
pub async fn ensure_workflow_spec(
    state: &AppState,
    caller: Option<&str>,
    api_spec_id: ApiSpecId,
    steps: &[WorkflowStep],
) -> Result<(), GatewayError> {
    let spec = state
        .specs
        .find_for_calls(api_spec_id)
        .await?
        .filter(|spec| reach(caller, spec.tenant_id.as_deref()) != Reach::None)
        .ok_or_else(|| {
            GatewayError::Validation(
                "api_spec_id does not reference a registered ApiSpec".to_string(),
            )
        })?;
    for step in steps {
        let Some(operation) = spec.operations.get(&step.operation_id) else {
            return Err(GatewayError::Validation(format!(
                "workflow step '{}' references unknown operation_id '{}'",
                step.name, step.operation_id
            )));
        };
        operation.check_path_parameters(&step.path_parameters)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reach_follows_the_lists() {
        assert_eq!(reach(Some("a"), Some("a")), Reach::Own);
        assert_eq!(reach(Some("a"), None), Reach::Read);
        assert_eq!(reach(Some("a"), Some("b")), Reach::None);
        assert_eq!(reach(None, None), Reach::Own);
        assert_eq!(reach(None, Some("a")), Reach::None);
        assert_eq!(session_reach(None, Some("a")), Reach::Own);
        assert_eq!(session_reach(Some("b"), Some("a")), Reach::None);
    }
}
