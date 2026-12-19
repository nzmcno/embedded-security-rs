//! Bounded Content-Security-Policy tokenizer for script and framing checks.
//!
//! This is **not** a full CSP Level 3 parser. It follows the serialized
//! policy grammar of W3C CSP3 §2.2 (policies separated by `,`, directives by
//! `;`, directive name then whitespace-separated source expressions; names
//! case-insensitive; the first occurrence of a directive wins) only as far as
//! needed for:
//!
//! - the effective script directive (`script-src`, else `default-src`;
//!   `script-src-elem`/`-attr` are not considered),
//! - `'unsafe-inline'` (ignored when a nonce or hash source is present,
//!   CSP3 §6.7.3.3), `'unsafe-eval'`,
//! - broad script sources: `*`, and scheme-only `http:`, `https:`, `data:`
//!   (ignored when `'strict-dynamic'` is present),
//! - presence of `frame-ancestors`.
//!
//! Multiple enforced policies are all enforced by browsers, so a weakness is
//! effective only if **every** enforced policy allows it.

use crate::bytes::{eq_ci, starts_with_ci, trim};

/// Maximum number of policies (across all CSP header lines) examined.
pub const MAX_CSP_POLICIES: usize = 8;
/// Maximum number of directives examined per policy.
pub const MAX_CSP_DIRECTIVES: usize = 64;
/// Maximum number of source expressions examined per directive.
pub const MAX_CSP_SOURCES: usize = 128;

/// Source-expression flags of one directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct SourceFlags {
    unsafe_inline: bool,
    unsafe_eval: bool,
    nonce_or_hash: bool,
    strict_dynamic: bool,
    broad: bool,
}

/// Assessment of a single serialized policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct PolicyAssessment {
    /// `script-src` or `default-src` present.
    pub restricts_scripts: bool,
    /// Inline script allowed (no script directive, or `'unsafe-inline'`
    /// without nonce/hash).
    pub allows_inline: bool,
    /// `eval()` allowed (no script directive, or `'unsafe-eval'`).
    pub allows_eval: bool,
    /// Scripts from any origin/scheme-wide source allowed (no script
    /// directive, or `*` / `http:` / `https:` / `data:` without
    /// `'strict-dynamic'`).
    pub allows_broad_sources: bool,
    /// `frame-ancestors` present.
    pub has_frame_ancestors: bool,
    /// A limit was hit; the assessment may be incomplete.
    pub truncated: bool,
}

fn scan_sources(tokens: &[u8], truncated: &mut bool) -> SourceFlags {
    let mut flags = SourceFlags::default();
    let mut count: usize = 0;
    for token in tokens.split(|b| b.is_ascii_whitespace()) {
        if token.is_empty() {
            continue;
        }
        count = count.saturating_add(1);
        if count > MAX_CSP_SOURCES {
            *truncated = true;
            break;
        }
        if eq_ci(token, b"'unsafe-inline'") {
            flags.unsafe_inline = true;
        } else if eq_ci(token, b"'unsafe-eval'") {
            flags.unsafe_eval = true;
        } else if eq_ci(token, b"'strict-dynamic'") {
            flags.strict_dynamic = true;
        } else if starts_with_ci(token, b"'nonce-")
            || starts_with_ci(token, b"'sha256-")
            || starts_with_ci(token, b"'sha384-")
            || starts_with_ci(token, b"'sha512-")
        {
            flags.nonce_or_hash = true;
        } else if token == b"*"
            || eq_ci(token, b"http:")
            || eq_ci(token, b"https:")
            || eq_ci(token, b"data:")
        {
            flags.broad = true;
        }
    }
    flags
}

/// Assesses one serialized policy (no `,`).
#[must_use]
pub fn assess_policy(policy: &[u8]) -> PolicyAssessment {
    let mut truncated = false;
    let mut script_src: Option<SourceFlags> = None;
    let mut default_src: Option<SourceFlags> = None;
    let mut has_frame_ancestors = false;
    let mut directives: usize = 0;

    for directive in policy.split(|&b| b == b';') {
        let directive = trim(directive);
        if directive.is_empty() {
            continue;
        }
        directives = directives.saturating_add(1);
        if directives > MAX_CSP_DIRECTIVES {
            truncated = true;
            break;
        }
        let name_end = directive
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .unwrap_or(directive.len());
        let name = directive.get(..name_end).unwrap_or(&[]);
        let rest = directive.get(name_end..).unwrap_or(&[]);
        if eq_ci(name, b"script-src") {
            if script_src.is_none() {
                script_src = Some(scan_sources(rest, &mut truncated));
            }
        } else if eq_ci(name, b"default-src") {
            if default_src.is_none() {
                default_src = Some(scan_sources(rest, &mut truncated));
            }
        } else if eq_ci(name, b"frame-ancestors") {
            has_frame_ancestors = true;
        }
    }

    let effective = script_src.or(default_src);
    match effective {
        None => PolicyAssessment {
            restricts_scripts: false,
            allows_inline: true,
            allows_eval: true,
            allows_broad_sources: true,
            has_frame_ancestors,
            truncated,
        },
        Some(f) => PolicyAssessment {
            restricts_scripts: true,
            allows_inline: f.unsafe_inline && !f.nonce_or_hash,
            allows_eval: f.unsafe_eval,
            allows_broad_sources: f.broad && !f.strict_dynamic,
            has_frame_ancestors,
            truncated,
        },
    }
}

/// Combined assessment of all enforced policies seen so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CspSummary {
    /// Number of policies assessed.
    pub policies: u16,
    /// At least one policy restricts scripts.
    pub restricts_scripts: bool,
    /// Every policy allows inline script.
    pub allows_inline: bool,
    /// Every policy allows `eval()`.
    pub allows_eval: bool,
    /// Every policy allows broad script sources.
    pub allows_broad_sources: bool,
    /// At least one policy sets `frame-ancestors`.
    pub has_frame_ancestors: bool,
    /// A limit was hit.
    pub truncated: bool,
}

impl CspSummary {
    /// Summary before any policy is added (all "allows" true: no policy
    /// restricts anything).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            policies: 0,
            restricts_scripts: false,
            allows_inline: true,
            allows_eval: true,
            allows_broad_sources: true,
            has_frame_ancestors: false,
            truncated: false,
        }
    }

    /// Adds every policy in one header field value (policies separated by
    /// `,`). Empty policies are skipped.
    pub fn add_header_value(&mut self, value: &[u8]) {
        for policy in value.split(|&b| b == b',') {
            if trim(policy).is_empty() {
                continue;
            }
            if usize::from(self.policies) >= MAX_CSP_POLICIES {
                self.truncated = true;
                return;
            }
            let a = assess_policy(policy);
            self.policies = self.policies.saturating_add(1);
            self.restricts_scripts |= a.restricts_scripts;
            self.allows_inline &= a.allows_inline;
            self.allows_eval &= a.allows_eval;
            self.allows_broad_sources &= a.allows_broad_sources;
            self.has_frame_ancestors |= a.has_frame_ancestors;
            self.truncated |= a.truncated;
        }
    }
}

impl Default for CspSummary {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy() {
        let a = assess_policy(b"default-src 'self'; frame-ancestors 'none'");
        assert!(a.restricts_scripts);
        assert!(!a.allows_inline && !a.allows_eval && !a.allows_broad_sources);
        assert!(a.has_frame_ancestors);
    }

    #[test]
    fn script_src_overrides_default_src() {
        let a = assess_policy(b"default-src 'self' 'unsafe-inline'; script-src 'self'");
        assert!(!a.allows_inline);
        let a = assess_policy(b"default-src 'self'; SCRIPT-SRC 'self' 'UNSAFE-INLINE'");
        assert!(a.allows_inline);
    }

    #[test]
    fn nonce_neutralises_unsafe_inline() {
        let a = assess_policy(b"script-src 'nonce-abc' 'unsafe-inline'");
        assert!(!a.allows_inline);
        let a = assess_policy(b"script-src 'sha256-xyz=' 'unsafe-inline'");
        assert!(!a.allows_inline);
    }

    #[test]
    fn eval_and_wildcards() {
        let a = assess_policy(b"script-src * 'unsafe-eval'");
        assert!(a.allows_eval && a.allows_broad_sources);
        let a = assess_policy(b"script-src https: 'nonce-r' 'strict-dynamic'");
        assert!(!a.allows_broad_sources);
        let a = assess_policy(b"script-src data:");
        assert!(a.allows_broad_sources);
    }

    #[test]
    fn first_directive_wins() {
        let a = assess_policy(b"script-src 'self'; script-src 'unsafe-inline'");
        assert!(!a.allows_inline);
    }

    #[test]
    fn no_script_directive_is_unrestricted() {
        let a = assess_policy(b"img-src 'self'");
        assert!(!a.restricts_scripts && a.allows_inline);
        let a = assess_policy(b"");
        assert!(!a.restricts_scripts);
    }

    #[test]
    fn multiple_policies_are_intersected() {
        let mut s = CspSummary::new();
        s.add_header_value(b"script-src 'self' 'unsafe-eval', script-src 'self'");
        assert_eq!(s.policies, 2);
        assert!(s.restricts_scripts);
        assert!(!s.allows_eval);
        let mut s = CspSummary::new();
        s.add_header_value(b"script-src 'unsafe-inline'");
        s.add_header_value(b"img-src *");
        assert!(s.allows_inline);
    }

    #[test]
    fn limits_set_truncated() {
        let mut s = CspSummary::new();
        s.add_header_value(b"a,b,c,d,e,f,g,h,i");
        assert_eq!(usize::from(s.policies), MAX_CSP_POLICIES);
        assert!(s.truncated);

        let mut many = std::vec::Vec::new();
        for _ in 0..=MAX_CSP_DIRECTIVES {
            many.extend_from_slice(b"img-src a;");
        }
        assert!(assess_policy(&many).truncated);

        let mut sources = std::vec::Vec::from(&b"script-src"[..]);
        for _ in 0..=MAX_CSP_SOURCES {
            sources.extend_from_slice(b" a");
        }
        assert!(assess_policy(&sources).truncated);
    }
}
