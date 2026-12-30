use super::ffi;

/// Explicit failures from the proved topic encoder and its allocation boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicEncodingError {
    MessageTooLarge,
    AllocationFailed,
    AbiRejected,
    InvalidOutput,
}

impl std::fmt::Display for TopicEncodingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MessageTooLarge => "subscription exceeds the protobuf message limit",
            Self::AllocationFailed => "subscription output allocation failed",
            Self::AbiRejected => "subscription encoding was rejected",
            Self::InvalidOutput => "subscription encoder output is invalid",
        })
    }
}

impl std::error::Error for TopicEncodingError {}

/// Size of the complete protobuf body, excluding its outer stream prefix.
///
/// This allocation calculation writes no wire bytes; the assembly is the encoder.
/// Empty topics still have a required field and occupy two bytes.
///
/// # Errors
/// Rejects lengths whose complete protobuf body would reach 2 GiB.
pub fn topic_subscription_encoded_len(length: usize) -> Result<usize, TopicEncodingError> {
    if length > 2_147_483_641 {
        return Err(TopicEncodingError::MessageTooLarge);
    }
    let prefix = (usize::BITS - length.leading_zeros()).max(1).div_ceil(7) as usize;
    Ok(1 + prefix + length)
}

/// Encode an opaque topic with the proved Linux GNU x86-64 assembly.
///
/// # Errors
/// Rejects oversized messages before allocating, allocation failure, ABI rejection,
/// and inconsistent assembly result metadata. Topic-name checks belong to callers.
pub fn encode_topic_subscription(topic: &[u8]) -> Result<Vec<u8>, TopicEncodingError> {
    let length = topic_subscription_encoded_len(topic.len())?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| TopicEncodingError::AllocationFailed)?;
    output.resize(length, 0);
    ffi::encode_subscription(topic, &mut output)?;
    Ok(output)
}
