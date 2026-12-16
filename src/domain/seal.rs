use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SealEnvelope {
    /// Protocol version identifier. Must be "seal/v1" per SEAL spec.
    pub protocol: String,
    pub security_token: String,
    pub signature: String,
    /// MCP JSON-RPC payload.
    pub payload: serde_json::Value,
    /// Container / workload ID for correlation.
    pub container_id: Option<String>,
    /// When the envelope was made, for replay prevention: an ISO 8601 UTC
    /// string on the wire (SEAL v1 RFC section 4.1.1), such as
    /// `2026-12-12T12:00:00.000Z`. The signature covers it in Unix seconds.
    #[serde(with = "iso_8601")]
    #[schema(value_type = String, format = DateTime, example = "2026-12-12T12:00:00.000Z")]
    pub timestamp: DateTime<Utc>,
}

/// An envelope timestamp as ISO 8601 (RFC 3339): a date, `T`, a time and a
/// zone. Unix seconds, or a time without its zone, is refused.
mod iso_8601 {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(at: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&at.to_rfc3339_opts(SecondsFormat::Millis, true))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<DateTime<Utc>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.as_bytes().get(10) != Some(&b'T') {
            return Err(D::Error::custom(format!(
                "timestamp '{text}' is not ISO 8601: expected YYYY-MM-DDTHH:MM:SS.sssZ"
            )));
        }
        DateTime::parse_from_rfc3339(&text)
            .map(|at| at.with_timezone(&Utc))
            .map_err(|e| D::Error::custom(format!("timestamp '{text}' is not ISO 8601: {e}")))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SealToolCall {
    pub method: String,
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SealToolParams {
    pub name: String,
    pub arguments: serde_json::Value,
}
