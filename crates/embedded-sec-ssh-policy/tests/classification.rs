//! Ratings, checked against the wording of the cited sources.

use embedded_sec_ssh_policy::{
    classify_cipher, classify_host_key, classify_key_exchange, classify_mac, rate, Category,
    CipherMode, HostKeyKind, HostKeyNeed, KexMarker, KeyExchangeName, MacMode, Rating, Role,
};

fn check(category: Category, rating: Rating, names: &[&str]) {
    for name in names {
        assert_eq!(rate(category, name), rating, "{name}");
    }
}

#[test]
fn key_exchange_status_of_rfc_9142() {
    // SHOULD NOT and MUST NOT in table 12.
    check(
        Category::KeyExchange,
        Rating::Weak,
        &[
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group1-sha1",
            "rsa1024-sha1",
            "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
            "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==",
            "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==",
        ],
    );
    // MAY, but SHA-1.
    check(
        Category::KeyExchange,
        Rating::Legacy,
        &["diffie-hellman-group14-sha1"],
    );
    // MUST, SHOULD and MAY.
    check(
        Category::KeyExchange,
        Rating::Acceptable,
        &[
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
            "curve25519-sha256",
            "curve448-sha512",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-1.3.132.0.36",
            "gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==",
        ],
    );
}

#[test]
fn curves_below_112_bits_are_weak() {
    // nistk163 and nistp192 (RFC 5656 section 10.2)
    for curve in ["1.3.132.0.1", "1.2.840.10045.3.1.1"] {
        for (category, prefix) in [
            (Category::KeyExchange, "ecdh-sha2-"),
            (Category::HostKey, "ecdsa-sha2-"),
            (Category::HostKey, "x509v3-ecdsa-sha2-"),
        ] {
            let name = format!("{prefix}{curve}");
            assert_eq!(rate(category, &name), Rating::Weak, "{name}");
        }
    }
}

#[test]
fn unknown_names_are_unknown() {
    let categories = [
        Category::KeyExchange,
        Category::HostKey,
        Category::Encryption,
        Category::Mac,
        Category::Compression,
    ];
    for category in categories {
        check(
            category,
            Rating::Unknown,
            &["", "example", "example@example.com", "AES128-CTR", "aes128-ctr "],
        );
    }
    check(
        Category::KeyExchange,
        Rating::Unknown,
        &["gss-", "gss-group1-sha1-", "ecdh-sha2-", "ecdh-sha2-1.2.3"],
    );
    // IANA: a family covers no names with an at-sign.
    check(
        Category::KeyExchange,
        Rating::Unknown,
        &[
            "gss-group14-sha256-x@example.com",
            "ecdh-sha2-nistp256@example.com",
        ],
    );
    // Registered, but the name does not tell the hash.
    check(
        Category::HostKey,
        Rating::Unknown,
        &["pgp-sign-rsa", "spki-sign-dss", "ecdsa-sha2-", "x509v3-ssh-ed25519"],
    );
}

#[test]
fn post_quantum_methods() {
    let is_post_quantum = |name| match classify_key_exchange(name) {
        Some(KeyExchangeName::Method(info)) => info.post_quantum,
        _ => false,
    };
    assert!(is_post_quantum("mlkem768x25519-sha256"));
    assert!(is_post_quantum("sntrup761x25519-sha512"));
    assert!(is_post_quantum("sntrup761x25519-sha512@openssh.com"));
    assert!(!is_post_quantum("curve25519-sha256"));
}

#[test]
fn markers_are_not_methods() {
    for (name, marker) in [
        ("ext-info-c", KexMarker::ExtInfo(Role::Client)),
        ("ext-info-s", KexMarker::ExtInfo(Role::Server)),
        ("kex-strict-c", KexMarker::StrictKex(Role::Client)),
        ("kex-strict-s-v00@openssh.com", KexMarker::StrictKexV00(Role::Server)),
        ("kexguess2@matt.ucc.asn.au", KexMarker::KexGuess2),
    ] {
        assert_eq!(classify_key_exchange(name), Some(KeyExchangeName::Marker(marker)));
        assert_eq!(rate(Category::KeyExchange, name), Rating::Unknown);
    }
}

#[test]
fn host_key_properties() {
    // RFC 8332: ssh-rsa signs with SHA-1, rsa-sha2-* does not.
    for name in [
        "ssh-rsa",
        "ssh-dss",
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-rsa-cert-v00@openssh.com",
        "ssh-dss-cert-v00@openssh.com",
        "x509v3-ssh-rsa",
    ] {
        let info = classify_host_key(name).unwrap();
        assert!(info.sha1_signature, "{name}");
        assert_eq!(info.rating, Rating::Weak, "{name}");
    }
    for name in ["rsa-sha2-256", "rsa-sha2-512-cert-v01@openssh.com", "x509v3-rsa2048-sha256"] {
        assert!(!classify_host_key(name).unwrap().sha1_signature, "{name}");
    }

    let kind = |name| classify_host_key(name).unwrap().kind;
    assert_eq!(kind("ecdsa-sha2-nistp256"), HostKeyKind::Ecdsa);
    assert_eq!(kind("ssh-ed25519"), HostKeyKind::Signature);
    assert_eq!(kind("null"), HostKeyKind::Null);
    for (kind, signature, ecdsa) in [
        (HostKeyKind::Ecdsa, true, true),
        (HostKeyKind::Signature, true, false),
        (HostKeyKind::Null, false, false),
    ] {
        assert_eq!(kind.satisfies(HostKeyNeed::Signature), signature);
        assert_eq!(kind.satisfies(HostKeyNeed::EcdsaKey), ecdsa);
        assert!(kind.satisfies(HostKeyNeed::Nothing));
    }
}

#[test]
fn cipher_ratings() {
    check(
        Category::Encryption,
        Rating::Weak,
        &["none", "arcfour", "arcfour256", "des-cbc", "3des-cbc", "blowfish-ctr"],
    );
    check(
        Category::Encryption,
        Rating::Legacy,
        &["aes128-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se"],
    );
    check(
        Category::Encryption,
        Rating::Acceptable,
        &["aes256-ctr", "aes128-gcm@openssh.com", "chacha20-poly1305", "AEAD_AES_128_GCM"],
    );
}

#[test]
fn terrapin_preconditions() {
    // draft-ietf-sshm-strict-kex-03 section 2.2
    let affected = |cipher, mac: &str| {
        classify_cipher(cipher)
            .unwrap()
            .mode
            .is_terrapin_affected(classify_mac(mac).map(|info| info.mode))
    };
    let (etm, plain) = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-256");
    assert!(affected("chacha20-poly1305@openssh.com", ""));
    assert!(affected("aes128-cbc", etm));
    assert!(!affected("aes128-cbc", plain));
    assert!(!affected("aes128-ctr", etm));
    assert!(!affected("aes128-gcm@openssh.com", etm));
}

#[test]
fn mac_properties() {
    for (name, mode, tag_bits) in [
        ("hmac-sha2-256", MacMode::EncryptAndMac, 256),
        ("hmac-sha1-96", MacMode::EncryptAndMac, 96),
        ("umac-64-etm@openssh.com", MacMode::EncryptThenMac, 64),
        ("AEAD_AES_256_GCM", MacMode::Aead, 128),
        ("none", MacMode::None, 0),
    ] {
        let info = classify_mac(name).unwrap();
        assert_eq!((info.mode, info.tag_bits), (mode, tag_bits), "{name}");
    }
    check(Category::Mac, Rating::Legacy, &["hmac-md5", "hmac-sha1-96", "hmac-ripemd160"]);
    check(Category::Mac, Rating::Acceptable, &["hmac-sha1", "hmac-sha2-512"]);
}

#[test]
fn only_some_aead_names_skip_mac_negotiation() {
    let mode = |name| classify_cipher(name).unwrap().mode;
    assert!(mode("aes128-gcm@openssh.com").ignores_mac_lists());
    assert!(mode("chacha20-poly1305@openssh.com").ignores_mac_lists());
    assert_eq!(mode("AEAD_AES_128_GCM"), CipherMode::GcmRfc5647);
    assert!(!mode("AEAD_AES_128_GCM").ignores_mac_lists());
    assert!(!mode("AEAD_AES_128_GCM").needs_separate_mac());
    assert!(mode("aes128-ctr").needs_separate_mac());
}

#[test]
fn compression_ratings() {
    check(Category::Compression, Rating::Acceptable, &["none", "zlib@openssh.com"]);
    check(Category::Compression, Rating::Legacy, &["zlib"]);
}
