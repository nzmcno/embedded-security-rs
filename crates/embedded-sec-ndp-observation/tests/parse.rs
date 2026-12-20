//! Reader, option decoding, checksum and validation tests (public API only).

mod common;

use core::net::Ipv6Addr;

use common::*;
use embedded_sec_ndp_observation::{
    icmpv6_checksum, parse_ndp, validate, verify_icmpv6_checksum, Error, Ipv6Meta, Ipv6Prefix,
    LinkLayerAddr, MessageType, NdOption, NdpBody, RouterPreference, Violation,
    INFINITE_LIFETIME, OPT_CAPTIVE_PORTAL, OPT_DNSSL, OPT_MTU, OPT_PREF64,
    OPT_PREFIX_INFORMATION, OPT_RDNSS, OPT_REDIRECTED_HEADER, OPT_ROUTE_INFORMATION,
    OPT_SOURCE_LINK_LAYER,
};

fn prefix(addr: Ipv6Addr, len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(addr, len).expect("valid test prefix")
}

// ----- fixed parts ----------------------------------------------------------

#[test]
fn router_solicitation_fields() {
    let m = parse_ndp(&RS_SLLA).expect("valid RS");
    assert_eq!(m.message_type(), MessageType::RouterSolicitation);
    assert_eq!(m.body, NdpBody::RouterSolicitation);
    assert_eq!(m.code, 0);
    assert_eq!(m.option_count(), 1);
    assert!(m.has_source_link_layer_option());
    assert_eq!(m.raw().len(), 16);
}

#[test]
fn router_advertisement_fields() {
    let m = parse_ndp(&RA_FULL).expect("valid RA");
    let NdpBody::RouterAdvertisement(adv) = m.body else {
        panic!("not an RA");
    };
    assert_eq!(adv.cur_hop_limit, 64);
    assert_eq!(adv.raw_flags, 0x08);
    assert!(!adv.managed && !adv.other && !adv.home_agent && !adv.proxy);
    assert_eq!(adv.preference, RouterPreference::High);
    assert_eq!(adv.router_lifetime_s, 1800);
    assert_eq!(adv.reachable_time_ms, 0);
    assert_eq!(adv.retrans_timer_ms, 0);
    assert_eq!(m.option_count(), 9);
}

#[test]
fn router_advertisement_flag_bits() {
    // M O H Prf=10 (reserved) P: 0x80|0x40|0x20|0x10|0x04 = 0xF4
    let msg = ra(0, 0xF4, 0, &[]);
    let NdpBody::RouterAdvertisement(r) = parse_ndp(&msg).expect("RA").body else {
        panic!("not an RA");
    };
    assert!(r.managed && r.other && r.home_agent && r.proxy);
    assert_eq!(r.preference, RouterPreference::Reserved);
    assert_eq!(r.preference.effective(), RouterPreference::Medium);
    // Prf=11 -> low
    let msg = ra(0, 0x18, 0, &[]);
    let NdpBody::RouterAdvertisement(r) = parse_ndp(&msg).expect("RA").body else {
        panic!("not an RA");
    };
    assert_eq!(r.preference, RouterPreference::Low);
}

#[test]
fn neighbor_solicitation_and_advertisement_fields() {
    let m = parse_ndp(&NS_SLLA).expect("NS");
    assert_eq!(m.body, NdpBody::NeighborSolicitation { target: HOST });
    let m = parse_ndp(&NA_OVERRIDE).expect("NA");
    let NdpBody::NeighborAdvertisement(adv) = m.body else {
        panic!("not an NA");
    };
    assert!(!adv.router && !adv.solicited && adv.override_flag);
    assert_eq!(adv.target, HOST);
    let opt = m.options().next().expect("TLLA").decode();
    assert_eq!(opt, Ok(NdOption::TargetLinkLayer(LinkLayerAddr::Ethernet(MAC_A))));
    // R and S flags
    let rs_flags = na(0xC0, HOST, None);
    let m = parse_ndp(&rs_flags).expect("NA");
    let NdpBody::NeighborAdvertisement(adv) = m.body else {
        panic!("not an NA");
    };
    assert!(adv.router && adv.solicited && !adv.override_flag);
}

#[test]
fn redirect_fields() {
    let m = parse_ndp(&REDIRECT).expect("Redirect");
    assert_eq!(
        m.body,
        NdpBody::Redirect {
            target: ROUTER2,
            destination: REMOTE
        }
    );
    assert_eq!(m.option_count(), 0);
}

#[test]
fn not_neighbor_discovery() {
    // Echo Request (128), MLDv2 report (143), ICMPv6 type 138 (router renumbering)
    for t in [128_u8, 138, 143, 0, 255] {
        assert_eq!(parse_ndp(&[t, 0, 0, 0, 0, 0, 0, 0]), Err(Error::NotNeighborDiscovery(t)));
    }
    assert_eq!(parse_ndp(&[]), Err(Error::Truncated));
}

// ----- truncation at every length -------------------------------------------

/// Checks every prefix of `full`: shorter than the fixed part -> Truncated;
/// exactly on an option boundary -> Ok; otherwise OptionOverrun(type of the
/// cut option).
fn check_every_truncation(full: &[u8], fixed: usize, boundaries: &[usize]) {
    for len in 0..=full.len() {
        let got = parse_ndp(&full[..len]);
        if len < fixed {
            assert_eq!(got, Err(Error::Truncated), "len {len}");
        } else if boundaries.contains(&len) {
            assert!(got.is_ok(), "len {len}: {got:?}");
        } else {
            let start = boundaries.iter().copied().filter(|b| *b < len).max().unwrap_or(fixed);
            assert_eq!(got, Err(Error::OptionOverrun(full[start])), "len {len}");
        }
    }
}

#[test]
fn every_truncation_of_every_fixture() {
    check_every_truncation(&RS_SLLA, 8, &[8, 16]);
    check_every_truncation(&RA_FULL, 16, &[16, 24, 32, 64, 88, 112, 128, 152, 168, 176]);
    check_every_truncation(&NS_SLLA, 24, &[24, 32]);
    check_every_truncation(&NS_DAD, 24, &[24]);
    check_every_truncation(&NA_OVERRIDE, 24, &[24, 32]);
    check_every_truncation(&REDIRECT, 40, &[40]);
}

#[test]
fn zero_length_option_rejects_message() {
    let mut msg = RS_SLLA;
    msg[9] = 0; // SLLA length 0
    assert_eq!(parse_ndp(&msg), Err(Error::ZeroLengthOption(1)));
}

#[test]
fn trailing_partial_option_header() {
    let mut msg = RS_SLLA.to_vec();
    msg.push(0x05); // one stray octet
    assert_eq!(parse_ndp(&msg), Err(Error::OptionOverrun(0x05)));
}

// ----- options of RA_FULL ---------------------------------------------------

#[test]
fn every_option_of_the_full_ra() {
    let m = parse_ndp(&RA_FULL).expect("RA");
    let opts: Vec<_> = m.options().map(|o| (o.option_type(), o.length(), o.decode())).collect();
    assert_eq!(opts.len(), 9);

    assert_eq!(
        opts[0].2,
        Ok(NdOption::SourceLinkLayer(LinkLayerAddr::Ethernet(ROUTER_MAC)))
    );
    assert_eq!(opts[1].2, Ok(NdOption::Mtu(1500)));

    let Ok(NdOption::PrefixInformation(p)) = opts[2].2 else {
        panic!("PIO: {:?}", opts[2]);
    };
    assert_eq!(p.prefix, prefix(Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0), 64));
    assert!(p.on_link && p.autonomous && !p.router_address);
    assert_eq!(p.valid_lifetime_s, 2_592_000);
    assert_eq!(p.preferred_lifetime_s, 604_800);
    assert!(!p.preferred_exceeds_valid());

    let Ok(NdOption::Rdnss(r)) = opts[3].2 else {
        panic!("RDNSS");
    };
    assert_eq!(r.lifetime_s(), 3600);
    assert_eq!(r.len(), 1);
    assert!(!r.is_empty());
    assert_eq!(r.addresses().collect::<Vec<_>>(), vec![DNS]);

    let Ok(NdOption::Dnssl(d)) = opts[4].2 else {
        panic!("DNSSL");
    };
    assert_eq!(d.lifetime_s(), 3600);
    assert_eq!(d.validate(), Ok(1));
    let name = d.names().next().expect("one name").expect("valid name");
    let mut buf = [0_u8; 32];
    let n = name.write_dotted(&mut buf).expect("fits");
    assert_eq!(&buf[..n], b"example.org");
    assert_eq!(name.dotted_len(), 11);
    assert_eq!(name.wire().len(), 13);

    let Ok(NdOption::RouteInformation(ri)) = opts[5].2 else {
        panic!("RIO");
    };
    assert_eq!(ri.prefix, prefix(Ipv6Addr::new(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0), 48));
    assert_eq!(ri.preference, RouterPreference::High);
    assert_eq!(ri.lifetime_s, 1800);

    let Ok(NdOption::CaptivePortal(c)) = opts[6].2 else {
        panic!("captive portal");
    };
    assert_eq!(c.uri_len(), 20);
    assert_eq!(c.uri(), b"https://example.org/");

    let Ok(NdOption::Pref64(p64)) = opts[7].2 else {
        panic!("PREF64");
    };
    assert_eq!(p64.lifetime_s, 1800);
    assert_eq!(p64.prefix, prefix(Ipv6Addr::new(0x2001, 0xDB8, 0x64, 0, 0, 0, 0, 0), 96));

    assert_eq!(opts[8].0, 200);
    assert_eq!(opts[8].2, Ok(NdOption::Unknown { option_type: 200, length: 1 }));
}

#[test]
fn debug_output_redacts_payload_like_options() {
    let m = parse_ndp(&RA_FULL).expect("RA");
    for o in m.options() {
        let raw = format!("{o:?}");
        assert!(!raw.contains("example"), "{raw}");
        let decoded = format!("{:?}", o.decode());
        assert!(!decoded.contains("example"), "{decoded}");
        assert!(!decoded.contains("101, 120"), "{decoded}"); // 'e','x' as numbers
    }
    // Addresses are identifiers but printed (consistent with arp-observation).
    let rdnss = m.options().nth(3).expect("RDNSS").decode();
    assert!(format!("{rdnss:?}").contains("2001:db8:1::53"));
    // Message Debug does not dump bytes.
    assert!(!format!("{m:?}").contains("example"));
}

// ----- per-option decoding rules --------------------------------------------

#[test]
fn prefix_information_rules() {
    let mut data = pio(HOST, 64, 0xC0, 10, 20);
    // preferred (20) > valid (10)
    let Ok(NdOption::PrefixInformation(p)) = NdOption::decode(3, 4, &data[2..]) else {
        panic!("PIO");
    };
    assert!(p.preferred_exceeds_valid());
    // bits after the prefix length are cleared
    assert_eq!(p.prefix.address(), Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0));
    data[2] = 129;
    assert_eq!(NdOption::decode(3, 4, &data[2..]), Err(Error::InvalidPrefixLength(129)));
    data[2] = 128;
    assert!(NdOption::decode(3, 4, &data[2..]).is_ok());
    assert_eq!(
        NdOption::decode(OPT_PREFIX_INFORMATION, 3, &data[2..24]),
        Err(Error::InvalidOptionLength { option_type: 3, length: 3 })
    );
    // R flag
    let r = pio(HOST, 64, 0x20, INFINITE_LIFETIME, INFINITE_LIFETIME);
    let Ok(NdOption::PrefixInformation(p)) = NdOption::decode(3, 4, &r[2..]) else {
        panic!("PIO");
    };
    assert!(p.router_address && !p.on_link && !p.autonomous);
}

#[test]
fn mtu_rules() {
    let m = mtu(1280);
    assert_eq!(NdOption::decode(OPT_MTU, 1, &m[2..]), Ok(NdOption::Mtu(1280)));
    assert_eq!(
        NdOption::decode(OPT_MTU, 2, &[0; 14]),
        Err(Error::InvalidOptionLength { option_type: OPT_MTU, length: 2 })
    );
}

#[test]
fn route_information_rules() {
    // length 1, prefix length 0 (default route), Prf low (11 -> 0x18)
    let ok = [0x00, 0x18, 0x00, 0x00, 0x00, 0x3C];
    let Ok(NdOption::RouteInformation(r)) = NdOption::decode(OPT_ROUTE_INFORMATION, 1, &ok) else {
        panic!("RIO");
    };
    assert_eq!(r.prefix.prefix_len(), 0);
    assert_eq!(r.preference, RouterPreference::Low);
    assert_eq!(r.lifetime_s, 60);
    // length 1 with prefix length 1 -> needs length >= 2
    let bad = [0x01, 0x00, 0x00, 0x00, 0x00, 0x3C];
    assert_eq!(
        NdOption::decode(OPT_ROUTE_INFORMATION, 1, &bad),
        Err(Error::InvalidOptionLength { option_type: 24, length: 1 })
    );
    // length 2 with prefix length 65 -> needs length 3
    let mut l2 = [0_u8; 14];
    l2[0] = 65;
    assert_eq!(
        NdOption::decode(OPT_ROUTE_INFORMATION, 2, &l2),
        Err(Error::InvalidOptionLength { option_type: 24, length: 2 })
    );
    // length 3 with prefix length 65 is fine
    let mut l3 = [0_u8; 22];
    l3[0] = 65;
    assert!(NdOption::decode(OPT_ROUTE_INFORMATION, 3, &l3).is_ok());
    // prefix length 129
    l3[0] = 129;
    assert_eq!(NdOption::decode(OPT_ROUTE_INFORMATION, 3, &l3), Err(Error::InvalidPrefixLength(129)));
    // reserved preference 10 -> 0x10
    let reserved = [0x00, 0x10, 0x00, 0x00, 0x00, 0x3C];
    assert_eq!(
        NdOption::decode(OPT_ROUTE_INFORMATION, 1, &reserved),
        Err(Error::ReservedRoutePreference)
    );
    // length 4 is never valid
    assert_eq!(
        NdOption::decode(OPT_ROUTE_INFORMATION, 4, &[0; 30]),
        Err(Error::InvalidOptionLength { option_type: 24, length: 4 })
    );
}

#[test]
fn rdnss_rules() {
    let two = rdnss(0, &[DNS, REMOTE]);
    assert_eq!(two[1], 5);
    let Ok(NdOption::Rdnss(r)) = NdOption::decode(OPT_RDNSS, 5, &two[2..]) else {
        panic!("RDNSS");
    };
    assert_eq!(r.lifetime_s(), 0);
    assert_eq!(r.addresses().collect::<Vec<_>>(), vec![DNS, REMOTE]);
    for bad_len in [1_u8, 2, 4] {
        let data = vec![0_u8; usize::from(bad_len) * 8 - 2];
        assert_eq!(
            NdOption::decode(OPT_RDNSS, bad_len, &data),
            Err(Error::InvalidOptionLength { option_type: OPT_RDNSS, length: bad_len })
        );
    }
}

fn dnssl_data(names: &[u8]) -> Vec<u8> {
    dnssl(60, names)
}

fn decode_dnssl(opt: &[u8]) -> Result<usize, Error> {
    match NdOption::decode(OPT_DNSSL, opt[1], &opt[2..])? {
        NdOption::Dnssl(d) => d.validate(),
        other => panic!("not DNSSL: {other:?}"),
    }
}

#[test]
fn dnssl_bounded_label_decode() {
    // two names: "a.example" and "b"
    let two = dnssl_data(b"\x01a\x07example\x00\x01b\x00");
    assert_eq!(decode_dnssl(&two), Ok(2));
    // label length 64 (> 63)
    let mut long_label = vec![64_u8];
    long_label.extend_from_slice(&[b'x'; 64]);
    long_label.push(0);
    assert_eq!(decode_dnssl(&dnssl_data(&long_label)), Err(Error::InvalidDomainName));
    // label of exactly 63 is fine
    let mut max_label = vec![63_u8];
    max_label.extend_from_slice(&[b'x'; 63]);
    max_label.push(0);
    assert_eq!(decode_dnssl(&dnssl_data(&max_label)), Ok(1));
    // compression pointer 0xC0 0x0C is not allowed (RFC 8106 §5.2)
    assert_eq!(decode_dnssl(&dnssl_data(b"\xC0\x0C")), Err(Error::InvalidDomainName));
    // name not terminated inside the option: "abcdefg" fills 8 octets exactly
    assert_eq!(decode_dnssl(&dnssl_data(b"\x07abcdefg")), Err(Error::InvalidDomainName));
    // non-zero octet in the padding
    let mut padded = dnssl_data(b"\x01a\x00");
    let last = padded.len() - 1;
    padded[last] = 0x01;
    assert_eq!(decode_dnssl(&padded), Err(Error::NonZeroPadding));
    // only padding (length 2, eight zero octets): zero names
    assert_eq!(decode_dnssl(&dnssl_data(&[0; 8])), Ok(0));
    // DNSSL length 1 is invalid
    assert_eq!(
        NdOption::decode(OPT_DNSSL, 1, &[0; 6]),
        Err(Error::InvalidOptionLength { option_type: OPT_DNSSL, length: 1 })
    );
}

#[test]
fn dnssl_name_length_limit() {
    // 4 labels of 63 octets: 4 × 64 + 1 = 257 wire octets > 255 -> invalid.
    let mut too_long = Vec::new();
    for _ in 0..4 {
        too_long.push(63);
        too_long.extend_from_slice(&[b'a'; 63]);
    }
    too_long.push(0);
    assert_eq!(decode_dnssl(&dnssl_data(&too_long)), Err(Error::InvalidDomainName));
    // 3 × 64 + (1 + 61) + 1 = 255 wire octets: the maximum, valid.
    let mut max = Vec::new();
    for _ in 0..3 {
        max.push(63);
        max.extend_from_slice(&[b'a'; 63]);
    }
    max.push(61);
    max.extend_from_slice(&[b'a'; 61]);
    max.push(0);
    assert_eq!(max.len(), 255);
    assert_eq!(decode_dnssl(&dnssl_data(&max)), Ok(1));
    // one more octet in the last label: 256 -> invalid
    let mut over = Vec::new();
    for _ in 0..3 {
        over.push(63);
        over.extend_from_slice(&[b'a'; 63]);
    }
    over.push(62);
    over.extend_from_slice(&[b'a'; 62]);
    over.push(0);
    assert_eq!(over.len(), 256);
    assert_eq!(decode_dnssl(&dnssl_data(&over)), Err(Error::InvalidDomainName));
}

#[test]
fn captive_portal_and_redirected_header() {
    let c = captive(b"https://example.org/x");
    let Ok(NdOption::CaptivePortal(p)) = NdOption::decode(OPT_CAPTIVE_PORTAL, c[1], &c[2..]) else {
        panic!("captive");
    };
    assert_eq!(p.uri_len(), 21);
    assert!(!format!("{p:?}").contains("example"));
    // 6 octets of URI exactly fill length 1 (no padding)
    let exact = captive(b"abcdef");
    assert_eq!(exact.len(), 8);
    let Ok(NdOption::CaptivePortal(p)) = NdOption::decode(OPT_CAPTIVE_PORTAL, 1, &exact[2..]) else {
        panic!("captive");
    };
    assert_eq!(p.uri_len(), 6);
    assert_eq!(
        NdOption::decode(OPT_REDIRECTED_HEADER, 2, &[0; 14]),
        Ok(NdOption::RedirectedHeader { len: 14 })
    );
}

#[test]
fn pref64_codes() {
    let expected = [(0_u8, 96_u8), (1, 64), (2, 56), (3, 48), (4, 40), (5, 32)];
    for (code, len) in expected {
        let mut o = pref64([0x20, 0x01, 0x0D, 0xB8, 0, 0x64, 0, 0, 0, 0, 0, 0], 600);
        o[3] |= code;
        let Ok(NdOption::Pref64(p)) = NdOption::decode(OPT_PREF64, 2, &o[2..]) else {
            panic!("PREF64 code {code}");
        };
        assert_eq!(p.prefix.prefix_len(), len);
        assert_eq!(p.lifetime_s, 600);
    }
    for code in [6_u8, 7] {
        let mut o = pref64([0; 12], 600);
        o[3] |= code;
        assert_eq!(NdOption::decode(OPT_PREF64, 2, &o[2..]), Err(Error::InvalidPref64Code(code)));
    }
    assert_eq!(
        NdOption::decode(OPT_PREF64, 3, &[0; 22]),
        Err(Error::InvalidOptionLength { option_type: OPT_PREF64, length: 3 })
    );
    // maximum scaled lifetime 8191 -> 65_528 s
    let o = [0xFF, 0xF8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let Ok(NdOption::Pref64(p)) = NdOption::decode(OPT_PREF64, 2, &o) else {
        panic!("PREF64");
    };
    assert_eq!(p.lifetime_s, 65_528);
}

#[test]
fn link_layer_other_types() {
    assert_eq!(
        NdOption::decode(OPT_SOURCE_LINK_LAYER, 2, &[0x11; 14]),
        Ok(NdOption::SourceLinkLayer(LinkLayerAddr::Other { len: 14 }))
    );
    assert_eq!(LinkLayerAddr::Other { len: 14 }.mac(), None);
    assert_eq!(LinkLayerAddr::Ethernet(MAC_A).mac(), Some(MAC_A));
}

// ----- checksum ---------------------------------------------------------------

#[test]
fn checksum_known_answer_router_solicitation() {
    // Hand derivation in src/checksum.rs: RS fe80::2 -> ff02::2, no options,
    // one's-complement sum 0x82ca, checksum 0x7d35.
    let rs = [0x85, 0x00, 0x7D, 0x35, 0, 0, 0, 0];
    let src = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    assert_eq!(icmpv6_checksum(src, ALL_ROUTERS, &rs), Some(0x7D35));
    assert!(verify_icmpv6_checksum(src, ALL_ROUTERS, &rs));
    let m = parse_ndp(&rs).expect("RS");
    assert_eq!(m.checksum, 0x7D35);
}

#[test]
fn sealed_fixtures_verify() {
    for (src, dst, msg) in [
        (HOST_LL, ALL_ROUTERS, &RS_SLLA[..]),
        (ROUTER, ALL_NODES, &RA_FULL[..]),
        (HOST_LL, HOST_SNM, &NS_SLLA[..]),
        (HOST_LL, ALL_NODES, &NA_OVERRIDE[..]),
        (ROUTER, HOST, &REDIRECT[..]),
    ] {
        let mut sealed = seal(src, dst, msg);
        assert!(verify_icmpv6_checksum(src, dst, &sealed));
        // Flipping the checksum's high octet can never keep the sum at 0xffff.
        sealed[2] ^= 0xFF;
        assert!(!verify_icmpv6_checksum(src, dst, &sealed));
    }
}

// ----- validation rules ---------------------------------------------------------

fn check(msg: &[u8], meta: &Ipv6Meta) -> Result<(), Violation> {
    let sealed = seal(meta.source, meta.destination, msg);
    let m = parse_ndp(&sealed).expect("parsable");
    validate(&m, meta, true)
}

#[test]
fn valid_messages_pass() {
    assert_eq!(check(&RS_SLLA, &meta(HOST_LL, ALL_ROUTERS, MAC_A)), Ok(()));
    assert_eq!(check(&RA_FULL, &meta(ROUTER, ALL_NODES, ROUTER_MAC)), Ok(()));
    assert_eq!(check(&NS_SLLA, &meta(HOST_LL, HOST_SNM, MAC_A)), Ok(()));
    assert_eq!(check(&NS_DAD, &meta(Ipv6Addr::UNSPECIFIED, HOST_SNM, MAC_A)), Ok(()));
    assert_eq!(check(&NA_OVERRIDE, &meta(HOST, ALL_NODES, MAC_A)), Ok(()));
    assert_eq!(check(&REDIRECT, &meta(ROUTER, HOST, ROUTER_MAC)), Ok(()));
    // RS from :: without options is valid
    assert_eq!(
        check(&RS_SLLA[..8], &meta(Ipv6Addr::UNSPECIFIED, ALL_ROUTERS, MAC_A)),
        Ok(())
    );
    // Redirect to the destination itself (target == destination, on-link)
    let mut on_link = REDIRECT;
    on_link[8..24].copy_from_slice(&REMOTE.octets());
    assert_eq!(check(&on_link, &meta(ROUTER, HOST, ROUTER_MAC)), Ok(()));
}

#[test]
fn hop_limit_must_be_255() {
    for hop in [0_u8, 1, 64, 254] {
        let mut m = meta(ROUTER, ALL_NODES, ROUTER_MAC);
        m.hop_limit = hop;
        assert_eq!(check(&RA_FULL, &m), Err(Violation::HopLimit(hop)));
    }
}

#[test]
fn code_must_be_zero() {
    let mut msg = NS_SLLA;
    msg[1] = 1;
    assert_eq!(check(&msg, &meta(HOST_LL, HOST_SNM, MAC_A)), Err(Violation::NonZeroCode(1)));
}

#[test]
fn checksum_mismatch_and_opt_out() {
    let mut sealed = seal(ROUTER, ALL_NODES, &RA_FULL);
    sealed[4] ^= 0xFF; // corrupt cur hop limit after sealing
    let m = parse_ndp(&sealed).expect("RA");
    let meta = meta(ROUTER, ALL_NODES, ROUTER_MAC);
    assert_eq!(validate(&m, &meta, true), Err(Violation::ChecksumMismatch));
    assert_eq!(validate(&m, &meta, false), Ok(()));
}

#[test]
fn fragmented_messages_are_invalid() {
    let mut m = meta(ROUTER, ALL_NODES, ROUTER_MAC);
    m.fragmented = true;
    assert_eq!(check(&RA_FULL, &m), Err(Violation::Fragmented));
}

#[test]
fn multicast_source_is_invalid() {
    assert_eq!(
        check(&NA_OVERRIDE, &meta(ALL_NODES, ALL_NODES, MAC_A)),
        Err(Violation::MulticastSource)
    );
}

#[test]
fn router_advertisement_source_must_be_link_local() {
    assert_eq!(
        check(&RA_FULL, &meta(HOST, ALL_NODES, ROUTER_MAC)),
        Err(Violation::SourceNotLinkLocal)
    );
    assert_eq!(
        check(&RA_FULL, &meta(Ipv6Addr::UNSPECIFIED, ALL_NODES, ROUTER_MAC)),
        Err(Violation::SourceNotLinkLocal)
    );
}

#[test]
fn unspecified_source_rules() {
    // RS from :: with SLLA
    assert_eq!(
        check(&RS_SLLA, &meta(Ipv6Addr::UNSPECIFIED, ALL_ROUTERS, MAC_A)),
        Err(Violation::UnspecifiedSourceWithLinkLayerOption)
    );
    // NS from :: with SLLA
    assert_eq!(
        check(&NS_SLLA, &meta(Ipv6Addr::UNSPECIFIED, HOST_SNM, MAC_A)),
        Err(Violation::UnspecifiedSourceWithLinkLayerOption)
    );
    // NS from :: to a non-solicited-node destination
    assert_eq!(
        check(&NS_DAD, &meta(Ipv6Addr::UNSPECIFIED, ALL_NODES, MAC_A)),
        Err(Violation::UnspecifiedSourceNotSolicitedNode)
    );
    assert_eq!(
        check(&NS_DAD, &meta(Ipv6Addr::UNSPECIFIED, HOST, MAC_A)),
        Err(Violation::UnspecifiedSourceNotSolicitedNode)
    );
}

#[test]
fn multicast_targets_are_invalid() {
    assert_eq!(
        check(&ns(ALL_NODES, None), &meta(HOST_LL, HOST_SNM, MAC_A)),
        Err(Violation::MulticastTarget)
    );
    assert_eq!(
        check(&na(0x20, ALL_NODES, Some(MAC_A)), &meta(HOST, ALL_NODES, MAC_A)),
        Err(Violation::MulticastTarget)
    );
}

#[test]
fn solicited_advertisement_to_multicast_is_invalid() {
    assert_eq!(
        check(&na(0x60, HOST, Some(MAC_A)), &meta(HOST, ALL_NODES, MAC_A)),
        Err(Violation::SolicitedFlagToMulticast)
    );
    // solicited to unicast is fine
    assert_eq!(check(&na(0x60, HOST, Some(MAC_A)), &meta(HOST, HOST_LL, MAC_A)), Ok(()));
}

#[test]
fn redirect_rules() {
    assert_eq!(
        check(&REDIRECT, &meta(HOST, HOST_LL, ROUTER_MAC)),
        Err(Violation::SourceNotLinkLocal)
    );
    let mut mcast_dst = REDIRECT;
    mcast_dst[24..40].copy_from_slice(&ALL_NODES.octets());
    assert_eq!(
        check(&mcast_dst, &meta(ROUTER, HOST, ROUTER_MAC)),
        Err(Violation::MulticastRedirectDestination)
    );
    let mut global_target = REDIRECT;
    global_target[8..24].copy_from_slice(&HOST.octets());
    assert_eq!(
        check(&global_target, &meta(ROUTER, HOST_LL, ROUTER_MAC)),
        Err(Violation::InvalidRedirectTarget)
    );
}

#[test]
fn validation_order_is_documented_order() {
    // fragmented beats hop limit beats code beats checksum
    let mut msg = NS_SLLA;
    msg[1] = 9;
    let m = parse_ndp(&msg).expect("NS"); // not sealed: checksum wrong too
    let mut meta = Ipv6Meta::new(HOST_LL, HOST_SNM, 1);
    meta.fragmented = true;
    assert_eq!(validate(&m, &meta, true), Err(Violation::Fragmented));
    meta.fragmented = false;
    assert_eq!(validate(&m, &meta, true), Err(Violation::HopLimit(1)));
    meta.hop_limit = 255;
    assert_eq!(validate(&m, &meta, true), Err(Violation::NonZeroCode(9)));
    let mut bad_sum = seal(HOST_LL, HOST_SNM, &NS_SLLA);
    bad_sum[2] ^= 0xFF;
    let m = parse_ndp(&bad_sum).expect("NS");
    assert_eq!(validate(&m, &meta, true), Err(Violation::ChecksumMismatch));
    // checksum is checked before the address rules
    let mut both = bad_sum.clone();
    both[8..24].copy_from_slice(&ALL_NODES.octets()); // multicast target
    let m = parse_ndp(&both).expect("NS");
    assert_eq!(validate(&m, &meta, true), Err(Violation::ChecksumMismatch));
    assert_eq!(validate(&m, &meta, false), Err(Violation::MulticastTarget));
}
