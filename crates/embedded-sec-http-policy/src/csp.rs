//! Bounded Content-Security-Policy tokenizer for script and framing checks.
//!
//! This is **not** a full CSP Level 3 parser. It follows the serialized
//! policy grammar of W3C CSP3 §2.2 (policies separated by `,`, directives by
//! `;`, directive name then whitespace-separated source expressions; names
//! case-insensitive; the first occurrence of a directive wins) only as far as
//! needed for:
//!
//! - the effective script directives (CSP3 §6.8.3): `script-src-elem` for
//!   script elements and `script-src-attr` for event handler attributes, else
//!   `script-src`, else `default-src`; `eval()` looks at the last two only,
//! - `'unsafe-inline'` (ignored when a well-formed nonce or hash source or
//!   `'strict-dynamic'` is present, CSP3 §6.7.3.2), `'unsafe-eval'`,
//! - broad script sources: any host (`*`, `https://*`, `*:443`), and
//!   scheme-only `http:`, `https:`, `ws:`, `wss:`, `data:` (ignored when
//!   `'strict-dynamic'` is present),
//! - `frame-ancestors`, and whether it allows any host.
//!
//! A directive with a non-ASCII byte is skipped, as in browsers (CSP3 §2.2.1).
//! Multiple enforced policies are all enforced by browsers, so a weakness is
//! effective only if **every** enforced policy allows it.

use crate::bytes::{eq_ci, split_once, starts_with_ci};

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
    any_host: bool,
    data: bool,
}

/// Assessment of a single serialized policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct PolicyAssessment {
    /// Script elements are restricted: `script-src-elem`, `script-src` or
    /// `default-src` present.
    pub restricts_scripts: bool,
    /// Inline script elements allowed (no script directive, or
    /// `'unsafe-inline'` without nonce, hash or `'strict-dynamic'`).
    pub allows_inline: bool,
    /// The same for event handler attributes such as `onclick`.
    pub allows_inline_handlers: bool,
    /// `eval()` allowed (no script directive, or `'unsafe-eval'`).
    pub allows_eval: bool,
    /// Scripts from any origin/scheme-wide source allowed (no script
    /// directive, or `*` / `https://*` / `http:` / `https:` / `data:` and
    /// the like without `'strict-dynamic'`).
    pub allows_broad_sources: bool,
    /// `frame-ancestors` present.
    pub has_frame_ancestors: bool,
    /// `frame-ancestors` present and it does not allow any host.
    pub restricts_framing: bool,
    /// A limit was hit; the assessment may be incomplete.
    pub truncated: bool,
}

/// `base64-value` of CSP3 §2.3.1.
fn is_base64_value(value: &[u8]) -> bool {
    let body = value
        .strip_suffix(b"==")
        .or_else(|| value.strip_suffix(b"="))
        .unwrap_or(value);
    !body.is_empty()
        && body
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
}

/// `true` for a complete `nonce-source` or `hash-source`. Browsers ignore
/// others, for example `'nonce-'` from an empty template variable.
fn is_nonce_or_hash(token: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 4] = [b"'nonce-", b"'sha256-", b"'sha384-", b"'sha512-"];
    PREFIXES.iter().any(|prefix| {
        starts_with_ci(token, prefix)
            && token
                .get(prefix.len()..)
                .and_then(|rest| rest.strip_suffix(b"'"))
                .is_some_and(is_base64_value)
    })
}

/// `true` if the source expression matches HTTP(S) URLs of every host: a
/// network scheme alone, or a host-source with host-part `*`
/// (CSP3 §6.7.2.8 and §6.7.2.9).
fn allows_any_host(token: &[u8]) -> bool {
    const SCHEMES: [&[u8]; 4] = [b"http", b"https", b"ws", b"wss"];
    let (scheme, after) = split_once(token, b':');
    let host_part = match after {
        Some(rest) if SCHEMES.iter().any(|known| eq_ci(known, scheme)) => {
            if rest.is_empty() {
                return true;
            }
            match rest.strip_prefix(b"//") {
                Some(host) => host,
                None => return false,
            }
        }
        _ => token,
    };
    host_part.split(|&b| b == b':' || b == b'/').next() == Some(&b"*"[..])
}

impl SourceFlags {
    /// `'unsafe-inline'` that nothing overrides (CSP3 §6.7.3.2).
    const fn allows_inline(self) -> bool {
        self.unsafe_inline && !self.nonce_or_hash && !self.strict_dynamic
    }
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
        } else if is_nonce_or_hash(token) {
            flags.nonce_or_hash = true;
        } else if allows_any_host(token) {
            flags.any_host = true;
        } else if eq_ci(token, b"data:") {
            flags.data = true;
        }
    }
    flags
}

/// Assesses one serialized policy (no `,`).
#[must_use]
pub fn assess_policy(policy: &[u8]) -> PolicyAssessment {
    let mut truncated = false;
    let mut script_src_elem: Option<SourceFlags> = None;
    let mut script_src_attr: Option<SourceFlags> = None;
    let mut script_src: Option<SourceFlags> = None;
    let mut default_src: Option<SourceFlags> = None;
    let mut frame_ancestors: Option<SourceFlags> = None;
    let mut directives: usize = 0;

    for directive in policy.split(|&b| b == b';') {
        let directive = directive.trim_ascii();
        if directive.is_empty() || !directive.is_ascii() {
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
        let slot = if eq_ci(name, b"script-src") {
            &mut script_src
        } else if eq_ci(name, b"script-src-elem") {
            &mut script_src_elem
        } else if eq_ci(name, b"script-src-attr") {
            &mut script_src_attr
        } else if eq_ci(name, b"default-src") {
            &mut default_src
        } else if eq_ci(name, b"frame-ancestors") {
            &mut frame_ancestors
        } else {
            continue;
        };
        if slot.is_none() {
            *slot = Some(scan_sources(rest, &mut truncated));
        }
    }

    // A missing directive allows everything.
    let eval = script_src.or(default_src);
    let elements = script_src_elem.or(eval);
    let handlers = script_src_attr.or(eval);
    PolicyAssessment {
        restricts_scripts: elements.is_some(),
        allows_inline: elements.map_or(true, SourceFlags::allows_inline),
        allows_inline_handlers: handlers.map_or(true, SourceFlags::allows_inline),
        allows_eval: eval.map_or(true, |f| f.unsafe_eval),
        allows_broad_sources: elements
            .map_or(true, |f| (f.any_host || f.data) && !f.strict_dynamic),
        has_frame_ancestors: frame_ancestors.is_some(),
        restricts_framing: frame_ancestors.is_some_and(|f| !f.any_host),
        truncated,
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
    /// Every policy allows inline script elements.
    pub allows_inline: bool,
    /// Every policy allows event handler attributes.
    pub allows_inline_handlers: bool,
    /// Every policy allows `eval()`.
    pub allows_eval: bool,
    /// Every policy allows broad script sources.
    pub allows_broad_sources: bool,
    /// At least one policy sets `frame-ancestors`.
    pub has_frame_ancestors: bool,
    /// At least one policy sets `frame-ancestors` without allowing any host.
    pub restricts_framing: bool,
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
            allows_inline_handlers: true,
            allows_eval: true,
            allows_broad_sources: true,
            has_frame_ancestors: false,
            restricts_framing: false,
            truncated: false,
        }
    }

    /// Adds every policy in one header field value (policies separated by
    /// `,`). Empty policies are skipped.
    pub fn add_header_value(&mut self, value: &[u8]) {
        for policy in value.split(|&b| b == b',') {
            if policy.trim_ascii().is_empty() {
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
            self.allows_inline_handlers &= a.allows_inline_handlers;
            self.allows_eval &= a.allows_eval;
            self.allows_broad_sources &= a.allows_broad_sources;
            self.has_frame_ancestors |= a.has_frame_ancestors;
            self.restricts_framing |= a.restricts_framing;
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
    fn malformed_nonce_or_hash_changes_nothing() {
        for policy in [
            &b"script-src 'nonce-' 'unsafe-inline'"[..],
            b"script-src 'nonce-abc 'unsafe-inline'",
            b"script-src 'nonce-{{n}}' 'unsafe-inline'",
            b"script-src 'nonce-a===' 'unsafe-inline'",
            b"script-src 'sha256-=' 'unsafe-inline'",
        ] {
            assert!(assess_policy(policy).allows_inline);
        }
        assert!(!assess_policy(b"script-src 'NONCE-a+/-_==' 'unsafe-inline'").allows_inline);
    }

    #[test]
    fn any_host_forms() {
        for source in [
            &b"*"[..], b"*:*", b"*:443", b"*/x.js", b"https://*", b"HTTP://*:8080/", b"http:", b"wss:",
        ] {
            assert!(allows_any_host(source), "{source:?}");
        }
        for source in [
            &b"'self'"[..], b"*.example.test", b"https://*.example.test", b"example.test:443", b"data:", b"blob:",
            b"ftp://*", b"https:/", b"",
        ] {
            assert!(!allows_any_host(source), "{source:?}");
        }
    }

    #[test]
    fn frame_ancestors_must_restrict() {
        let a = assess_policy(b"frame-ancestors *; frame-ancestors 'none'");
        assert!(a.has_frame_ancestors && !a.restricts_framing);
        let a = assess_policy(b"frame-ancestors 'self' https:");
        assert!(a.has_frame_ancestors && !a.restricts_framing);
        for policy in [&b"frame-ancestors"[..], b"frame-ancestors 'none'", b"frame-ancestors https://a.example.test"] {
            assert!(assess_policy(policy).restricts_framing);
        }
        let mut s = CspSummary::new();
        s.add_header_value(b"frame-ancestors *, frame-ancestors 'self'");
        assert!(s.restricts_framing);
    }

    #[test]
    fn non_ascii_directive_is_skipped() {
        let a = assess_policy(b"script-src 'self' \xc3\xa9; frame-ancestors 'none' \xa0");
        assert!(!a.restricts_scripts && !a.has_frame_ancestors);
        // A skipped directive does not hide a later one with the same name.
        let a = assess_policy(b"script-src \xff; script-src 'self' 'unsafe-inline'");
        assert!(a.restricts_scripts && a.allows_inline);
    }

    #[test]
    fn strict_dynamic_neutralises_unsafe_inline() {
        let a = assess_policy(b"script-src 'strict-dynamic' 'unsafe-inline'");
        assert!(!a.allows_inline && !a.allows_inline_handlers);
    }

    #[test]
    fn element_and_attribute_directives() {
        let a = assess_policy(b"script-src 'self'; script-src-elem * 'unsafe-inline'");
        assert!(a.allows_inline && a.allows_broad_sources);
        assert!(!a.allows_inline_handlers && !a.allows_eval);

        let a = assess_policy(b"script-src 'self'; script-src-attr 'unsafe-inline'");
        assert!(a.allows_inline_handlers);
        assert!(!a.allows_inline && !a.allows_broad_sources);

        // They replace script-src and default-src, also with stricter lists.
        let a = assess_policy(b"default-src * 'unsafe-inline'; script-src-elem 'self'; SCRIPT-SRC-ATTR 'none'");
        assert!(a.restricts_scripts);
        assert!(!a.allows_inline && !a.allows_inline_handlers && !a.allows_broad_sources);

        // Alone, each leaves the other kind and eval() unrestricted.
        let a = assess_policy(b"script-src-elem 'self' 'unsafe-eval'");
        assert!(a.restricts_scripts && !a.allows_inline);
        assert!(a.allows_inline_handlers && a.allows_eval);
        let a = assess_policy(b"script-src-attr 'none'");
        assert!(!a.restricts_scripts && a.allows_inline && a.allows_broad_sources);
        assert!(!a.allows_inline_handlers);
    }

    #[test]
    fn inline_kinds_are_intersected_separately() {
        let mut s = CspSummary::new();
        s.add_header_value(b"script-src 'self'; script-src-elem 'unsafe-inline'");
        s.add_header_value(b"script-src 'self'; script-src-attr 'unsafe-inline'");
        assert!(!s.allows_inline && !s.allows_inline_handlers);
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
