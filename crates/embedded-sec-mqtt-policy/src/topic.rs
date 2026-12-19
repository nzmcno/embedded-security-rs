//! Topic name and topic filter rules (MQTT 3.1.1 §4.7, MQTT 5.0 §4.7).

use core::fmt;

/// Why a topic name or topic filter is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TopicError {
    /// Zero-length topic name or filter (§4.7.3 requires at least one character;
    /// MQTT 5.0 allows an empty PUBLISH topic only together with a Topic Alias).
    Empty,
    /// A topic name (PUBLISH, will topic) contains `+` or `#` (§4.7.1).
    WildcardInTopicName,
    /// `#` is not the last level of a filter.
    MultiLevelWildcardNotLast,
    /// `#` shares a level with other characters (e.g. `a/b#`).
    MultiLevelWildcardNotWholeLevel,
    /// `+` shares a level with other characters (e.g. `a+/b`).
    SingleLevelWildcardNotWholeLevel,
}

impl fmt::Display for TopicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty topic",
            Self::WildcardInTopicName => "wildcard character in topic name",
            Self::MultiLevelWildcardNotLast => "'#' is not the last topic level",
            Self::MultiLevelWildcardNotWholeLevel => "'#' does not occupy a whole topic level",
            Self::SingleLevelWildcardNotWholeLevel => "'+' does not occupy a whole topic level",
        })
    }
}

impl core::error::Error for TopicError {}

/// Shape of a syntactically valid topic filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct FilterShape {
    /// Number of levels (separated by `/`), saturating at `u16::MAX`.
    pub level_count: u16,
    /// At least one `+` level.
    pub has_single_level_wildcard: bool,
    /// Ends with a `#` level.
    pub has_multi_level_wildcard: bool,
    /// Every level is a wildcard and the last is `#` (e.g. `#`, `+/#`):
    /// matches every topic that does not start with `$`.
    pub matches_all_topics: bool,
    /// Starts with `$` (server-specific topics such as `$SYS`, §4.7.2).
    pub dollar_prefixed: bool,
    /// Starts with `$SYS` and contains a wildcard.
    pub sys_wildcard: bool,
    /// Starts with `$share/` (MQTT 5.0 shared subscription, §4.8.2).
    pub shared: bool,
}

/// Validates a topic name as used in PUBLISH and will topics.
///
/// Checks emptiness and the absence of wildcard characters. UTF-8 validity and
/// U+0000 are already enforced by the decoder.
///
/// # Errors
///
/// [`TopicError::Empty`] or [`TopicError::WildcardInTopicName`].
pub fn validate_topic_name(topic: &str) -> Result<(), TopicError> {
    if topic.is_empty() {
        return Err(TopicError::Empty);
    }
    if topic.bytes().any(|b| b == b'+' || b == b'#') {
        return Err(TopicError::WildcardInTopicName);
    }
    Ok(())
}

/// Validates wildcard placement in a topic filter (SUBSCRIBE, UNSUBSCRIBE).
///
/// `#` must be the last level and occupy it entirely; `+` must occupy an
/// entire level (MQTT 3.1.1 §4.7.1.2–4.7.1.3, MQTT 5.0 §4.7.1.2–4.7.1.3).
///
/// # Errors
///
/// A [`TopicError`] describing the first rule violated.
pub fn validate_topic_filter(filter: &str) -> Result<FilterShape, TopicError> {
    if filter.is_empty() {
        return Err(TopicError::Empty);
    }
    let mut shape = FilterShape::default();
    let mut all_wildcards = true;
    let mut levels = filter.split('/').peekable();
    while let Some(level) = levels.next() {
        shape.level_count = shape.level_count.saturating_add(1);
        let is_last = levels.peek().is_none();
        if level.contains('#') {
            if level != "#" {
                return Err(TopicError::MultiLevelWildcardNotWholeLevel);
            }
            if !is_last {
                return Err(TopicError::MultiLevelWildcardNotLast);
            }
            shape.has_multi_level_wildcard = true;
        } else if level.contains('+') {
            if level != "+" {
                return Err(TopicError::SingleLevelWildcardNotWholeLevel);
            }
            shape.has_single_level_wildcard = true;
        } else {
            all_wildcards = false;
        }
    }
    let has_wildcard = shape.has_single_level_wildcard || shape.has_multi_level_wildcard;
    shape.matches_all_topics = all_wildcards && shape.has_multi_level_wildcard;
    shape.dollar_prefixed = filter.starts_with('$');
    shape.sys_wildcard = filter.starts_with("$SYS") && has_wildcard;
    shape.shared = filter.starts_with("$share/");
    Ok(shape)
}

/// `true` if `topic` starts with any non-empty prefix in `prefixes`.
pub(crate) fn has_sensitive_prefix(topic: &str, prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|p| !p.is_empty() && topic.starts_with(*p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_names() {
        assert_eq!(validate_topic_name("sensors/t1"), Ok(()));
        assert_eq!(validate_topic_name("/"), Ok(()));
        assert_eq!(validate_topic_name(""), Err(TopicError::Empty));
        assert_eq!(validate_topic_name("a/+"), Err(TopicError::WildcardInTopicName));
        assert_eq!(validate_topic_name("a/#"), Err(TopicError::WildcardInTopicName));
        assert_eq!(validate_topic_name("a#b"), Err(TopicError::WildcardInTopicName));
    }

    // Valid/invalid examples paraphrased from MQTT 3.1.1 §4.7.1.2 and §4.7.1.3.
    #[test]
    fn filter_wildcard_rules() {
        assert!(validate_topic_filter("sport/tennis/player1/#").is_ok());
        assert!(validate_topic_filter("sport/#").is_ok());
        assert!(validate_topic_filter("#").is_ok());
        assert!(validate_topic_filter("+").is_ok());
        assert!(validate_topic_filter("+/tennis/#").is_ok());
        assert!(validate_topic_filter("sport/+/player1").is_ok());
        assert!(validate_topic_filter("/+").is_ok());
        assert_eq!(
            validate_topic_filter("sport/tennis#"),
            Err(TopicError::MultiLevelWildcardNotWholeLevel)
        );
        assert_eq!(
            validate_topic_filter("sport/tennis/#/ranking"),
            Err(TopicError::MultiLevelWildcardNotLast)
        );
        assert_eq!(validate_topic_filter("#/"), Err(TopicError::MultiLevelWildcardNotLast));
        assert_eq!(
            validate_topic_filter("sport+"),
            Err(TopicError::SingleLevelWildcardNotWholeLevel)
        );
        assert_eq!(validate_topic_filter(""), Err(TopicError::Empty));
    }

    #[test]
    fn filter_shapes() {
        let s = validate_topic_filter("#").unwrap();
        assert!(s.matches_all_topics && s.has_multi_level_wildcard);
        assert_eq!(s.level_count, 1);

        let s = validate_topic_filter("+/#").unwrap();
        assert!(s.matches_all_topics);
        assert_eq!(s.level_count, 2);

        let s = validate_topic_filter("+/+").unwrap();
        assert!(!s.matches_all_topics);
        assert!(s.has_single_level_wildcard);

        let s = validate_topic_filter("/#").unwrap();
        assert!(!s.matches_all_topics);

        let s = validate_topic_filter("$SYS/#").unwrap();
        assert!(s.sys_wildcard && s.dollar_prefixed && !s.matches_all_topics);

        let s = validate_topic_filter("$SYS/broker/uptime").unwrap();
        assert!(!s.sys_wildcard && s.dollar_prefixed);

        let s = validate_topic_filter("$share/g1/a/+").unwrap();
        assert!(s.shared && !s.sys_wildcard);

        let s = validate_topic_filter("a/b/c").unwrap();
        assert_eq!(s.level_count, 3);
        assert!(!s.has_single_level_wildcard && !s.has_multi_level_wildcard);
    }

    #[test]
    fn sensitive_prefix_matching() {
        let prefixes = ["config/", "", "secrets"];
        assert!(has_sensitive_prefix("config/wifi", &prefixes));
        assert!(has_sensitive_prefix("secrets", &prefixes));
        assert!(!has_sensitive_prefix("telemetry/t", &prefixes));
        assert!(!has_sensitive_prefix("x", &[""]));
        assert!(!has_sensitive_prefix("x", &[]));
    }
}
