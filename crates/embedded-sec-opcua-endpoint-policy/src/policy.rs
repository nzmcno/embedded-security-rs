/// What the operator accepts. The default accepts nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    pub(crate) sign_only_accepted: bool,
    pub(crate) anonymous_accepted: bool,
}

impl Policy {
    /// Accepts nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sign_only_accepted: false,
            anonymous_accepted: false,
        }
    }

    /// Whether readable but signed messages are accepted, because the values
    /// are not confidential. Lowers `OPCUA-SIGN-ONLY` from Medium to Info.
    #[must_use]
    pub const fn with_sign_only_accepted(mut self, accepted: bool) -> Self {
        self.sign_only_accepted = accepted;
        self
    }

    /// Whether sessions without a user are accepted. Lowers `OPCUA-ANONYMOUS`
    /// from Low to Info, and only where messages are protected and the client
    /// application has to authenticate with a policy whose status is not
    /// [`Deprecated`](crate::PolicyStatus::Deprecated). Everywhere else it has
    /// no effect.
    #[must_use]
    pub const fn with_anonymous_accepted(mut self, accepted: bool) -> Self {
        self.anonymous_accepted = accepted;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_accepts_nothing() {
        assert_eq!(Policy::new(), Policy::default());
        assert!(!Policy::new().sign_only_accepted);
        assert!(!Policy::new().anonymous_accepted);
    }

    #[test]
    fn setters_change_one_field_each() {
        let policy = Policy::new().with_sign_only_accepted(true);
        assert!(policy.sign_only_accepted && !policy.anonymous_accepted);
        let policy = Policy::new().with_anonymous_accepted(true);
        assert!(policy.anonymous_accepted && !policy.sign_only_accepted);
    }
}
