use super::ffi;

/// Explicit decoder failures; no Rust parser substitutes for a rejected call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicSubscriptionError {
    MessageTooLarge,
    Malformed,
    MissingTopic,
    ResourceLimit,
    AbiRejected,
    InvalidOutput,
}

impl std::fmt::Display for TopicSubscriptionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MessageTooLarge => "subscription exceeds the protobuf message limit",
            Self::Malformed => "malformed topic subscription",
            Self::MissingTopic => "subscription has no topic",
            Self::ResourceLimit => "subscription exceeds the group depth limit",
            Self::AbiRejected => "subscription decoding was rejected",
            Self::InvalidOutput => "subscription decoder output is invalid",
        })
    }
}

impl std::error::Error for TopicSubscriptionError {}

/// Borrow the last top-level LEN field 1 after validating the complete protobuf body.
///
/// Topic bytes are opaque and may be empty. Application topic-name checks belong
/// to the caller. Unknown fields are checked and skipped, including groups up to
/// a local resource limit of 100 levels; this depth policy is not a Waggle rule.
///
/// # Errors
/// Rejects bodies larger than the protobuf int31 limit, malformed records, a
/// missing topic, excessive group depth, ABI rejection, or inconsistent output.
pub fn decode_topic_subscription(bytes: &[u8]) -> Result<&[u8], TopicSubscriptionError> {
    if bytes.len() > i32::MAX as usize {
        return Err(TopicSubscriptionError::MessageTooLarge);
    }
    let span = ffi::decode_subscription(bytes)?;
    let start = usize::try_from(span.offset).map_err(|_| TopicSubscriptionError::InvalidOutput)?;
    let length = usize::try_from(span.length).map_err(|_| TopicSubscriptionError::InvalidOutput)?;
    let end = start
        .checked_add(length)
        .ok_or(TopicSubscriptionError::InvalidOutput)?;
    bytes
        .get(start..end)
        .ok_or(TopicSubscriptionError::InvalidOutput)
}
