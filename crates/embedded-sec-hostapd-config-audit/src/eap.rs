//! What the values of `phase1`, `phase2` and `ca_cert` in `wpa_supplicant.conf`
//! mean for a login with 802.1X.
//!
//! wpa_supplicant does not split `phase1` into words. It searches the text for each
//! word that it knows, so a word counts at any position. The functions here do the
//! same and keep only the result, no text.

use crate::text::Decoded;

/// Login methods with a tunnel or a certificate that a network allows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Methods {
    /// One of them checks the certificate of the server.
    pub(crate) certificate: bool,
    pub(crate) peap: bool,
    pub(crate) ttls: bool,
    pub(crate) fast: bool,
    pub(crate) teap: bool,
}

impl Methods {
    pub(crate) const NONE: Self = Self {
        certificate: false,
        peap: false,
        ttls: false,
        fast: false,
        teap: false,
    };

    /// Without `eap`, wpa_supplicant accepts every method of its build. TEAP is left
    /// out, because the default build does not have it.
    pub(crate) const DEFAULT: Self = Self {
        certificate: true,
        peap: true,
        ttls: true,
        fast: true,
        teap: false,
    };

    /// `eap` is there but refused: only the check of the server is judged.
    pub(crate) const UNKNOWN: Self = Self {
        certificate: true,
        ..Self::NONE
    };

    /// Whether there is a method with a login inside a tunnel.
    pub(crate) const fn has_tunnel(self) -> bool {
        self.peap || self.ttls || self.fast || self.teap
    }
}

/// Words about TLS, which `phase1` and `phase2` share.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Tls {
    /// TLS 1.0 or 1.1 is switched on, or TLS 1.2 is switched off and nothing newer on.
    pub(crate) is_old: bool,
    /// A check of the certificate or of the connection is relaxed.
    pub(crate) is_relaxed: bool,
}

impl Tls {
    fn read(text: &Decoded<'_>) -> Self {
        let has = |word: &[u8]| text.contains(word);
        // `=0` switches a version on. It is tested after `=1`, so it wins.
        let on_1_0 = has(b"tls_disable_tlsv1_0=0");
        let on_1_1 = has(b"tls_disable_tlsv1_1=0");
        let off_1_0 = has(b"tls_disable_tlsv1_0=1") && !on_1_0;
        let off_1_1 = has(b"tls_disable_tlsv1_1=1") && !on_1_1;
        let off_1_2 = has(b"tls_disable_tlsv1_2=1") && !has(b"tls_disable_tlsv1_2=0");
        // TLS 1.3 is off in tunnels unless it is switched on.
        let off_1_3 = !has(b"tls_disable_tlsv1_3=0");
        let only_old = off_1_2 && off_1_3 && !(off_1_0 && off_1_1);
        Self {
            is_old: on_1_0 || on_1_1 || only_old,
            is_relaxed: has(b"tls_disable_time_checks=1")
                || has(b"tls_allow_md5=1")
                || (has(b"allow_unsafe_renegotiation=1") && !has(b"allow_unsafe_renegotiation=0")),
        }
    }
}

/// Words of `phase1` that are judged, or that say nothing about protection.
const KNOWN_IN_PHASE1: &str = "
    allow_canned_success allow_unsafe_renegotiation fast_provisioning phase2_auth
    teap_provisioning tls_allow_md5 tls_disable_time_checks tls_disable_tlsv1_0
    tls_disable_tlsv1_1 tls_disable_tlsv1_2 tls_disable_tlsv1_3
    fast_max_pac_list_len fast_pac_format include_tls_length pbc peap_outer_success
    peaplabel peapver result_ind sim_min_num_chal teap_max_pac_list_len teap_pac_format
    tls_disable_session_ticket";

/// The same for `phase2`.
const KNOWN_IN_PHASE2: &str = "
    auth autheap allow_unsafe_renegotiation tls_allow_md5 tls_disable_time_checks
    tls_disable_tlsv1_0 tls_disable_tlsv1_1 tls_disable_tlsv1_2 tls_disable_tlsv1_3
    include_tls_length mschapv2_retry tls_disable_session_ticket";

/// What `phase1` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Phase1 {
    pub(crate) tls: Tls,
    /// A success message counts without a login.
    pub(crate) canned_success: bool,
    /// PEAP does not need a login inside the tunnel.
    pub(crate) inner_auth_off: bool,
    /// EAP-FAST may take a PAC from a server that it has not checked.
    pub(crate) fast_unchecked: bool,
    /// The same for TEAP.
    pub(crate) teap_unchecked: bool,
    /// There is a word that the crate does not judge.
    pub(crate) has_more: bool,
}

impl Phase1 {
    pub(crate) fn read(text: &Decoded<'_>) -> Self {
        Self {
            tls: Tls::read(text),
            canned_success: text.contains(b"allow_canned_success=1"),
            // 0 is tested before 1 and 2.
            inner_auth_off: text.contains(b"phase2_auth=0"),
            fast_unchecked: is_odd(text, b"fast_provisioning="),
            teap_unchecked: is_odd(text, b"teap_provisioning="),
            has_more: !has_only(text, KNOWN_IN_PHASE1),
        }
    }
}

/// Which methods a tunnel accepts for the login inside.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Inner {
    /// Nothing is chosen, so the server chooses among all methods of the build.
    Any,
    Chosen {
        /// A method that gives the password itself to the server.
        plaintext: bool,
        /// A method with a second TLS connection.
        tls: bool,
    },
    /// The method with the tunnel does not start with this text.
    Refused,
}

/// What `phase2` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Phase2 {
    pub(crate) tls: Tls,
    /// For PEAP, EAP-FAST and TEAP.
    pub(crate) inner: Inner,
    /// For EAP-TTLS, which reads the same text in another way.
    pub(crate) ttls: Inner,
    /// There is a word that the crate does not judge.
    pub(crate) has_more: bool,
}

impl Phase2 {
    /// `phase2` is not set.
    pub(crate) const UNSET: Self = Self {
        tls: Tls {
            is_old: false,
            is_relaxed: false,
        },
        inner: Inner::Any,
        ttls: Inner::Any,
        has_more: false,
    };

    pub(crate) fn read(text: &Decoded<'_>) -> Self {
        Self {
            tls: Tls::read(text),
            inner: chosen_methods(text, b"auth="),
            ttls: chosen_by_ttls(text),
            has_more: !has_only(text, KNOWN_IN_PHASE2),
        }
    }
}

/// Inner methods that send the password as it is. One-time passwords are among
/// them, because wpa_supplicant uses `password` if there is no `otp`.
const PLAINTEXT: [&[u8]; 2] = [b"GTC", b"OTP"];
const WITH_TLS: [&[u8]; 2] = [b"TLS", b"UNAUTH-TLS"];
/// The other inner methods. WSC and the methods with a tunnel are refused.
const OTHER: [&[u8]; 15] = [
    b"MSCHAPV2",
    b"MD5",
    b"LEAP",
    b"PWD",
    b"SIM",
    b"AKA",
    b"AKA'",
    b"PSK",
    b"GPSK",
    b"SAKE",
    b"EKE",
    b"PAX",
    b"IKEV2",
    b"TNC",
    b"VENDOR-TEST",
];

/// Reads the methods after `prefix`, which counts at the beginning and after a space,
/// but not after a tab.
fn chosen_methods(text: &Decoded<'_>, prefix: &[u8]) -> Inner {
    let mut rest = text.clone();
    let mut counts = true;
    let mut found = None;
    loop {
        if let Some(name) = rest.strip_prefix(prefix) {
            if counts {
                let is = |methods: &[&[u8]]| {
                    methods.iter().find_map(|method| after_word(&name, method))
                };
                let (plaintext, tls) = found.unwrap_or((false, false));
                (found, rest) = if let Some(after) = is(&PLAINTEXT) {
                    (Some((true, tls)), after)
                } else if let Some(after) = is(&WITH_TLS) {
                    (Some((plaintext, true)), after)
                } else if let Some(after) = is(&OTHER) {
                    (Some((plaintext, tls)), after)
                } else {
                    return Inner::Refused;
                };
            } else {
                rest = name;
            }
            counts = true;
            continue;
        }
        match rest.next() {
            Some(byte) => counts = byte == b' ',
            None => break,
        }
    }
    found.map_or(Inner::Any, |(plaintext, tls)| Inner::Chosen { plaintext, tls })
}

/// What follows `word` and the space behind it, if the text starts with this word.
fn after_word<'a>(text: &Decoded<'a>, word: &[u8]) -> Option<Decoded<'a>> {
    let mut rest = text.strip_prefix(word)?;
    matches!(rest.next(), None | Some(b' ')).then_some(rest)
}

/// EAP-TTLS accepts one `auth=` with a method that is not EAP, or any number of
/// `autheap=`, but not both.
fn chosen_by_ttls(text: &Decoded<'_>) -> Inner {
    let mut chosen = None;
    let mut rest = text.clone();
    let mut is_start = true;
    loop {
        if is_start {
            if let Some(name) = rest.strip_prefix(b"auth=") {
                let is = |method: &[u8]| {
                    name.strip_prefix(method)
                        .is_some_and(|mut rest| matches!(rest.next(), None | Some(b' ' | b'\t')))
                };
                let plaintext = is(b"PAP");
                let is_known = plaintext || is(b"MSCHAPV2") || is(b"MSCHAP") || is(b"CHAP");
                if !is_known || chosen.is_some() {
                    return Inner::Refused;
                }
                let tls = false;
                chosen = Some(Inner::Chosen { plaintext, tls });
            }
        }
        match rest.next() {
            Some(byte) => is_start = matches!(byte, b' ' | b'\t'),
            None => break,
        }
    }
    match chosen {
        Some(_) if text.contains(b"autheap=") => Inner::Refused,
        Some(chosen) => chosen,
        None => chosen_methods(text, b"autheap="),
    }
}

/// Whether the number after `word` is odd. Its lowest bit allows to get a PAC from an
/// unchecked server, the next one from a checked server.
fn is_odd(text: &Decoded<'_>, word: &[u8]) -> bool {
    let Some(rest) = text.after(word) else {
        return false;
    };
    let mut rest = rest
        .skip_while(|byte| matches!(byte, b' ' | b'\t'..=b'\r'))
        .peekable();
    if matches!(rest.peek(), Some(b'+' | b'-')) {
        rest.next();
    }
    rest.take_while(u8::is_ascii_digit)
        .last()
        .is_some_and(|digit| (digit - b'0') % 2 == 1)
}

/// Whether every word between spaces and tabs is one of `names` with `=` behind it. A
/// second `=` may belong to another word, as in `peapver=0,crypto_binding=0`, which
/// wpa_supplicant finds as well. So the answer is `false` then.
fn has_only(text: &Decoded<'_>, names: &str) -> bool {
    let mut rest = text.clone();
    let mut is_start = true;
    let mut has_sign = false;
    loop {
        let word = rest.clone();
        match rest.next() {
            None => return true,
            Some(b' ' | b'\t') => is_start = true,
            Some(_) if is_start => {
                is_start = false;
                has_sign = false;
                let is_known = names.split_ascii_whitespace().any(|name| {
                    word.strip_prefix(name.as_bytes())
                        .is_some_and(|mut rest| rest.next() == Some(b'='))
                });
                if !is_known {
                    return false;
                }
            }
            Some(b'=') if has_sign => return false,
            Some(b'=') => has_sign = true,
            Some(_) => {}
        }
    }
}

/// What `ca_cert` or `ca_cert2` names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ca {
    /// A file or other source with certificates of authorities.
    Authority,
    /// The hash of the one certificate that is accepted.
    OneServer,
    /// Every login fails: `probe://` only shows the certificate and then refuses it,
    /// and a malformed `hash://` stops the login at the beginning.
    Unusable,
}

impl Ca {
    pub(crate) fn read(text: &Decoded<'_>) -> Self {
        if text.strip_prefix(b"probe://").is_some() {
            return Self::Unusable;
        }
        if text.strip_prefix(b"hash://").is_none() {
            return Self::Authority;
        }
        let is_hash = text
            .strip_prefix(b"hash://server/sha256/")
            .is_some_and(|mut hash| {
                hash.clone().count() == 64 && hash.all(|digit| digit.is_ascii_hexdigit())
            });
        if is_hash {
            Self::OneServer
        } else {
            Self::Unusable
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn phase1(text: &str) -> Phase1 {
        Phase1::read(&Decoded::plain(text.as_bytes()))
    }

    fn phase2(text: &str) -> (Inner, Inner) {
        let phase2 = Phase2::read(&Decoded::plain(text.as_bytes()));
        (phase2.inner, phase2.ttls)
    }

    const fn chosen(plaintext: bool, tls: bool) -> Inner {
        Inner::Chosen { plaintext, tls }
    }

    #[test]
    fn versions_of_tls() {
        for (text, is_old) in [
            ("", false),
            ("tls_disable_tlsv1_0=0", true),
            ("tls_disable_tlsv1_1=0", true),
            ("tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1", false),
            // The order does not matter.
            ("tls_disable_tlsv1_0=1 tls_disable_tlsv1_0=0", true),
            ("tls_disable_tlsv1_0=0 tls_disable_tlsv1_0=1", true),
            // No space is needed.
            ("peapver=0,tls_disable_tlsv1_1=0", true),
            // Only TLS 1.0 and 1.1 are left.
            ("tls_disable_tlsv1_2=1", true),
            ("tls_disable_tlsv1_2=1 tls_disable_tlsv1_3=0", false),
            ("tls_disable_tlsv1_2=1 tls_disable_tlsv1_2=0", false),
            ("tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1 tls_disable_tlsv1_2=1", false),
            ("tls_disable_tlsv1_3=0", false),
            ("TLS_DISABLE_TLSV1_0=0", false),
        ] {
            assert_eq!(phase1(text).tls.is_old, is_old, "{text}");
        }
    }

    #[test]
    fn relaxed_checks() {
        for (text, is_relaxed) in [
            ("tls_disable_time_checks=1", true),
            ("tls_disable_time_checks=1 tls_disable_time_checks=0", true),
            ("tls_disable_time_checks=0", false),
            ("tls_allow_md5=1", true),
            ("allow_unsafe_renegotiation=1", true),
            ("allow_unsafe_renegotiation=1 allow_unsafe_renegotiation=0", false),
        ] {
            assert_eq!(phase1(text).tls.is_relaxed, is_relaxed, "{text}");
        }
    }

    #[test]
    fn other_words_of_phase1() {
        assert!(phase1("allow_canned_success=1").canned_success);
        assert!(!phase1("allow_canned_success=0").canned_success);
        assert!(phase1("phase2_auth=2 phase2_auth=0").inner_auth_off);
        assert!(!phase1("phase2_auth=1").inner_auth_off);
        for (value, expected) in [
            ("0", false),
            ("1", true),
            ("2", false),
            ("3", true),
            ("13", true),
            ("12x3", false),
            (" 1", true),
            ("-1", true),
            ("x1", false),
            ("", false),
            // The first one counts.
            ("2 fast_provisioning=1", false),
        ] {
            assert_eq!(
                phase1(&format!("fast_provisioning={value}")).fast_unchecked,
                expected,
                "{value}"
            );
        }
        assert!(phase1("teap_provisioning=1").teap_unchecked);
        assert!(!phase1("teap_provisioning=1").fast_unchecked);
    }

    #[test]
    fn words_that_are_not_judged() {
        for (text, has_more) in [
            ("", false),
            ("peapver=0 peaplabel=1", false),
            (" \tpeapver=0  ", false),
            ("peapver=0 crypto_binding=0", true),
            ("peapver", true),
            ("peapver2=0", true),
            ("made_up=1", true),
            // The program finds the second word too.
            ("peapver=0,crypto_binding=0", true),
            ("peapver=0,1 peaplabel=1", false),
        ] {
            assert_eq!(phase1(text).has_more, has_more, "{text}");
        }
        let more = |text: &str| Phase2::read(&Decoded::plain(text.as_bytes())).has_more;
        assert!(!more("auth=MSCHAPV2 mschapv2_retry=0"));
        assert!(more("auth=MSCHAPV2 phase2_auth=0"));
    }

    #[test]
    fn inner_methods() {
        let other = chosen(false, false);
        for (text, expected) in [
            ("", (Inner::Any, Inner::Any)),
            ("mschapv2_retry=0", (Inner::Any, Inner::Any)),
            ("auth=MSCHAPV2", (other, other)),
            ("auth=PAP", (Inner::Refused, chosen(true, false))),
            ("auth=CHAP", (Inner::Refused, other)),
            ("auth=GTC", (chosen(true, false), Inner::Refused)),
            ("auth=OTP", (chosen(true, false), Inner::Refused)),
            ("auth=TLS", (chosen(false, true), Inner::Refused)),
            ("auth=TLS auth=GTC", (chosen(true, true), Inner::Refused)),
            ("auth=MSCHAPV2 auth=MSCHAPV2", (other, Inner::Refused)),
            ("auth=mschapv2", (Inner::Refused, Inner::Refused)),
            ("auth=PEAP", (Inner::Refused, Inner::Refused)),
            ("auth=", (Inner::Refused, Inner::Refused)),
            // PEAP does not know `autheap=` and accepts every method.
            ("autheap=GTC", (Inner::Any, chosen(true, false))),
            ("autheap=MSCHAPV2 autheap=TLS", (Inner::Any, chosen(false, true))),
            ("autheap=WSC", (Inner::Any, Inner::Refused)),
            ("auth=MSCHAPV2 autheap=MD5", (other, Inner::Refused)),
            // A tab ends a word for EAP-TTLS only.
            ("mschapv2_retry=0\tauth=PAP", (Inner::Any, chosen(true, false))),
            ("auth=MSCHAPV2\tx=1", (Inner::Refused, other)),
            // Not at the beginning of a word. The second one directly after it counts.
            ("xauth=GTC", (Inner::Any, Inner::Any)),
            ("xauth=auth=GTC", (chosen(true, false), Inner::Any)),
        ] {
            assert_eq!(phase2(text), expected, "{text:?}");
        }
    }

    #[test]
    fn sources_of_certificates() {
        let hash = "0f".repeat(32);
        for (text, expected) in [
            (format!("hash://server/sha256/{hash}"), Ca::OneServer),
            ("/etc/ssl/example-ca.pem".into(), Ca::Authority),
            ("blob://example".into(), Ca::Authority),
            ("probe://".into(), Ca::Unusable),
            ("probe://example".into(), Ca::Unusable),
            (format!("hash://server/sha256/{hash}0"), Ca::Unusable),
            (format!("hash://server/sha256/{}", &hash[1..]), Ca::Unusable),
            (format!("hash://server/sha256/g{}", &hash[1..]), Ca::Unusable),
            (format!("hash://server/sha1/{hash}"), Ca::Unusable),
            ("hash://".into(), Ca::Unusable),
        ] {
            assert_eq!(Ca::read(&Decoded::plain(text.as_bytes())), expected, "{text}");
        }
    }
}
