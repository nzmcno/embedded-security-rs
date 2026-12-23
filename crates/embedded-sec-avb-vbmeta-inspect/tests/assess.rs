//! Every finding, with the complete list of codes in most tests.

mod common;

use common::*;
use embedded_sec_avb_vbmeta_inspect::{
    assess, parse_footer, parse_partition, parse_vbmeta, CheckedBy, ExpectedPartition, Finding,
    ImageRole, Place, Policy, Severity, MAX_DESCRIPTORS,
};

/// Offset of the first descriptor in a structure from `Spec::clean`.
const FIRST: usize = 576;

fn place(change: impl FnOnce(&mut Spec), finding: Finding) -> Place {
    let mut spec = Spec::clean();
    change(&mut spec);
    let report = judge_as(ImageRole::TopLevel, &spec);
    let entry = report.iter().find(|entry| entry.finding() == finding);
    entry.expect("finding is missing").place()
}

#[test]
fn the_clean_structure() {
    check(|_| {}, &[]);
    let report = judge_as(ImageRole::TopLevel, &Spec::clean());
    assert_eq!(report.highest_severity(), Some(Severity::Info));
    assert!(report.contains(Finding::SignatureNotVerified));
    let without_sha2 = cfg!(not(feature = "sha2"));
    assert_eq!(report.contains(Finding::HashNotChecked), without_sha2);
    assert_eq!(report.contains(Finding::TestKeyNotChecked), without_sha2);
}

#[test]
fn what_the_caller_does_not_state_is_reported() {
    let input = Spec::clean().build();
    let codes = codes(&report(&input, &Policy::new(ImageRole::TopLevel)));
    assert_eq!(
        codes,
        ["AVB-KEY-NOT-COMPARED", "AVB-ROLLBACK-NOT-COMPARED", "AVB-PARTITIONS-NOT-COMPARED"]
    );
}

#[test]
fn unsigned_and_unknown_algorithms() {
    let report = judge_as(ImageRole::TopLevel, &Spec::unsigned());
    assert_eq!(codes(&report), ["AVB-ALGORITHM-NONE"]);
    assert!(!report.contains(Finding::SignatureNotVerified));
    check(|s| s.algorithm = 9, &["AVB-ALGORITHM-UNKNOWN"]);
}

#[test]
fn stored_hash() {
    check(|s| s.hash = Some(vec![1; 31]), &["AVB-HASH-LENGTH"]);
    let wrong: &[&str] = if cfg!(feature = "sha2") { &["AVB-HASH-MISMATCH"] } else { &[] };
    check(|s| s.hash = Some(vec![1; 32]), wrong);
    // SHA-512 is computed as well.
    check(|s| s.algorithm = 4, &[]);
    check(
        |s| {
            s.algorithm = 4;
            s.hash = Some(vec![1; 64]);
        },
        wrong,
    );
}

#[test]
fn signature() {
    check(|s| s.signature = vec![0x5A; 255], &["AVB-SIGNATURE-LENGTH"]);
    check(|s| s.signature = vec![0; 256], &["AVB-SIGNATURE-BLANK"]);
    check(|s| s.signature = vec![0xFF; 256], &["AVB-SIGNATURE-BLANK"]);

    let spec = Spec { signature: Vec::new(), ..Spec::clean() };
    let report = judge_as(ImageRole::TopLevel, &spec);
    assert_eq!(codes(&report), ["AVB-SIGNATURE-LENGTH"]);
    assert!(!report.contains(Finding::SignatureNotVerified));
}

#[test]
fn public_key() {
    check(|s| s.key.clear(), &["AVB-KEY-MISSING"]);
    check(
        |s| {
            s.algorithm = 2;
            s.signature = vec![0x5A; 512];
        },
        &["AVB-KEY-SIZE"],
    );
    // An even modulus.
    check(|s| s.key[263] = 2, &["AVB-KEY-MALFORMED", "AVB-KEY-UNEXPECTED"]);
    // The last byte belongs to R^2 mod n, which is not checked.
    check(|s| s.key[519] ^= 1, &["AVB-KEY-UNEXPECTED"]);
    // Behind 456 bytes of descriptors.
    assert_eq!(
        place(|s| s.key[519] ^= 1, Finding::KeyUnexpected),
        Place::Offset(FIRST + 456)
    );
}

#[test]
fn ml_dsa() {
    let ml_dsa = |s: &mut Spec, minor| {
        s.algorithm = 7;
        s.signature = vec![0x5A; 3309];
        s.key = ml_dsa_key();
        s.minor = minor;
    };
    check(|s| ml_dsa(s, 4), &["AVB-KEY-UNEXPECTED", "AVB-ALGORITHM-MLDSA"]);
    check(
        |s| ml_dsa(s, 3),
        &["AVB-KEY-UNEXPECTED", "AVB-ALGORITHM-MLDSA", "AVB-VERSION-UNDERSTATED"],
    );
    // There is no digest of an ML-DSA test key in the table, with or without the feature.
    let mut spec = Spec::clean();
    ml_dsa(&mut spec, 4);
    assert!(judge_as(ImageRole::TopLevel, &spec).contains(Finding::TestKeyNotChecked));
}

#[test]
fn structure() {
    // 288 and 976 bytes.
    check(|s| s.block = 8, &["AVB-BLOCK-ALIGNMENT"]);
    check(|s| s.release[47] = b'x', &["AVB-RELEASE-STRING"]);
    check(|s| s.metadata = vec![1; 70_000], &["AVB-TOO-LARGE"]);
    check(|s| s.minor = 4, &[]);
    check(|s| s.minor = 5, &["AVB-VERSION-NEWER"]);
    check(|s| s.reserved = 1, &["AVB-RESERVED-NONZERO"]);
    assert_eq!(place(|s| s.reserved = 1, Finding::ReservedNonzero), Place::Offset(200));
    check(|s| s.slack = 1, &["AVB-UNUSED-BYTES"]);
    assert_eq!(place(|s| s.slack = 1, Finding::UnusedBytes), Place::Offset(256 + 288));
}

#[test]
fn the_largest_structure_that_libavb_loads() {
    let size = |s: &Spec| s.build().len();
    let mut spec = Spec::clean();
    // Header 256, authentication block 320, descriptors 456, key 520.
    spec.metadata = vec![1; 65_536 - 256 - 320 - 456 - 520];
    assert_eq!(size(&spec), 65_536);
    assert!(!judge_as(ImageRole::TopLevel, &spec).contains(Finding::TooLarge));
    spec.metadata.push(1);
    assert_eq!(size(&spec), 65_536 + 64);
    assert!(judge_as(ImageRole::TopLevel, &spec).contains(Finding::TooLarge));
}

#[test]
fn data_behind_the_structure() {
    let policy = Policy::new(ImageRole::TopLevel);
    let clean = Spec::clean().build();
    for (byte, found) in [(0, false), (0xFF, false), (1, true)] {
        let mut input = clean.clone();
        input.extend([0, byte]);
        let report = report(&input, &policy);
        let entry = report.iter().find(|entry| entry.finding() == Finding::TrailingBytes);
        let expected = found.then_some(Place::Offset(clean.len() + 1));
        assert_eq!(entry.map(|entry| entry.place()), expected);
    }
    assert_eq!(Finding::TrailingBytes.code(), "AVB-TRAILING-BYTES");
}

#[test]
fn flags_of_the_top_level() {
    check(|s| s.flags = 1, &["AVB-FLAG-HASHTREE-DISABLED"]);
    check(|s| s.flags = 2, &["AVB-FLAG-VERIFICATION-DISABLED"]);
    check(|s| s.flags = 4, &["AVB-FLAGS-UNKNOWN"]);
    check(
        |s| s.flags = 7,
        &["AVB-FLAG-HASHTREE-DISABLED", "AVB-FLAG-VERIFICATION-DISABLED", "AVB-FLAGS-UNKNOWN"],
    );
}

#[test]
fn rollback_index() {
    check(|s| s.rollback_index = 4, &["AVB-ROLLBACK-BELOW-MINIMUM"]);
    check(
        |s| s.rollback_index = 0,
        &["AVB-ROLLBACK-BELOW-MINIMUM", "AVB-ROLLBACK-ZERO"],
    );
    check(|s| s.rollback_index = 4_294_967_295, &[]);
    check(|s| s.rollback_index = 4_294_967_296, &["AVB-ROLLBACK-VERY-HIGH"]);
}

#[test]
fn rollback_index_location_of_the_top_level() {
    let location = |location, minor| {
        move |s: &mut Spec| {
            s.location = location;
            s.minor = minor;
        }
    };
    check(location(31, 2), &[]);
    check(location(31, 1), &["AVB-VERSION-UNDERSTATED"]);
    check(location(32, 2), &["AVB-ROLLBACK-LOCATION-RANGE"]);
}

#[test]
fn chain_descriptors() {
    let key = rsa_key();
    let add = |chains: &[(&str, u32)]| {
        let chains: Vec<_> =
            chains.iter().map(|(name, location)| chain(name, *location, 0, &key)).collect();
        move |s: &mut Spec| s.descriptors.extend(chains)
    };
    check(add(&[("vendor", 1), ("odm", 31)]), &["AVB-CHAIN-NOT-FOLLOWED"]);
    for location in [0, 32, u32::MAX] {
        check(
            add(&[("vendor", location)]),
            &["AVB-ROLLBACK-LOCATION-RANGE", "AVB-CHAIN-NOT-FOLLOWED"],
        );
    }
    check(
        add(&[("vendor", 1), ("odm", 1)]),
        &["AVB-ROLLBACK-LOCATION-SHARED", "AVB-CHAIN-NOT-FOLLOWED"],
    );
    // The location of the top level itself.
    check(
        |s| {
            s.location = 3;
            s.minor = 2;
            add(&[("vendor", 3)])(s);
        },
        &["AVB-ROLLBACK-LOCATION-SHARED", "AVB-CHAIN-NOT-FOLLOWED"],
    );
}

#[test]
fn keys_and_flags_of_chain_descriptors() {
    let mut even = rsa_key();
    even[263] = 2;
    let cases: [(&[u8], &str); 3] = [
        (&[], "AVB-KEY-MISSING"),
        (&[1; 519], "AVB-KEY-SIZE"),
        (&even, "AVB-KEY-MALFORMED"),
    ];
    for (key, code) in cases {
        check(
            |s| s.descriptors.push(chain("vendor", 1, 0, key)),
            &[code, "AVB-CHAIN-NOT-FOLLOWED"],
        );
    }
    let flags = |flags, minor| {
        move |s: &mut Spec| {
            s.descriptors.push(chain("vendor", 1, flags, &rsa_key()));
            s.minor = minor;
        }
    };
    check(flags(1, 3), &["AVB-CHAIN-NOT-FOLLOWED", "AVB-DO-NOT-USE-AB"]);
    check(
        flags(1, 2),
        &["AVB-VERSION-UNDERSTATED", "AVB-CHAIN-NOT-FOLLOWED", "AVB-DO-NOT-USE-AB"],
    );
    check(flags(2, 3), &["AVB-FLAGS-UNKNOWN", "AVB-CHAIN-NOT-FOLLOWED"]);
    // Fixed part 92, name 6.
    let first_place =
        place(|s| s.descriptors.insert(0, chain("vendor", 1, 0, &[1])), Finding::KeySize);
    assert_eq!(first_place, Place::Offset(FIRST + 98));
}

#[test]
fn partition_names() {
    let add = |name: &[u8], flags| {
        let hash = Hash { name: name.to_vec(), flags, ..Hash::boot() }.build();
        move |s: &mut Spec| {
            s.descriptors.push(hash);
            s.minor = 1;
        }
    };
    check(add(b"dtbo", 0), &[]);
    check(add(&[b'a'; 31], 0), &[]);
    for name in [&b""[..], &[b'a'; 32], b"dt\0bo", b"\xFF"] {
        check(add(name, 0), &["AVB-NAME-INVALID"]);
    }
    check(add(b"boot", 0), &["AVB-PARTITION-TWICE"]);
    check(add(b"system", 0), &["AVB-PARTITION-TWICE"]);
    check(add(b"dtbo_a", 0), &["AVB-NAME-SLOT-SUFFIX"]);
    check(add(b"dtbo_b", 1), &["AVB-DO-NOT-USE-AB"]);
}

#[test]
fn hash_descriptors() {
    let boot = |change: fn(&mut Hash), minor| {
        move |s: &mut Spec| {
            let mut hash = Hash::boot();
            change(&mut hash);
            s.descriptors[0] = hash.build();
            s.minor = minor;
        }
    };
    check(boot(|h| h.image_size = 0, 0), &["AVB-COVERS-NOTHING"]);
    check(
        boot(
            |h| {
                h.algorithm = "sha1";
                h.digest = vec![0x52; 20];
            },
            0,
        ),
        &["AVB-HASH-ALGORITHM"],
    );
    check(boot(|h| h.digest = vec![0x52; 20], 0), &["AVB-DIGEST-LENGTH"]);
    check(boot(|h| h.digest = vec![0; 32], 0), &["AVB-DIGEST-BLANK"]);
    check(boot(|h| h.salt.clear(), 0), &["AVB-SALT-MISSING"]);
    check(boot(|h| h.salt = vec![0; 32], 0), &["AVB-SALT-MISSING"]);
    check(boot(|h| h.flags = 4, 0), &["AVB-FLAGS-UNKNOWN"]);
    check(
        boot(|h| h.flags = 1, 0),
        &["AVB-VERSION-UNDERSTATED", "AVB-DO-NOT-USE-AB"],
    );
    // Persistent digest: without salt, but no finding for that.
    check(
        boot(
            |h| {
                h.digest.clear();
                h.salt.clear();
            },
            1,
        ),
        &["AVB-PERSISTENT-DIGEST", "AVB-PERSISTENT-WITH-AB"],
    );
    check(
        boot(
            |h| {
                h.digest.clear();
                h.flags = 1;
            },
            1,
        ),
        &["AVB-PERSISTENT-DIGEST", "AVB-DO-NOT-USE-AB"],
    );
}

#[test]
fn hashtree_descriptors() {
    let system = |change: fn(&mut Hashtree), minor| {
        move |s: &mut Spec| {
            let mut tree = Hashtree::system();
            change(&mut tree);
            s.descriptors[1] = tree.build();
            s.minor = minor;
        }
    };
    check(
        system(
            |t| {
                t.algorithm = "sha1";
                t.digest = vec![0x62; 20];
            },
            0,
        ),
        &["AVB-HASHTREE-SHA1"],
    );
    check(
        system(
            |t| {
                t.algorithm = "md5";
                t.digest = vec![0x62; 16];
            },
            0,
        ),
        &["AVB-HASHTREE-ALGORITHM"],
    );
    check(
        system(
            |t| {
                t.algorithm = "sha384";
                t.digest = vec![0x62; 48];
            },
            0,
        ),
        &[],
    );
    check(
        system(
            |t| {
                t.algorithm = "sha384";
                t.digest.clear();
                t.flags = 1;
            },
            1,
        ),
        &["AVB-HASHTREE-ALGORITHM", "AVB-PERSISTENT-DIGEST", "AVB-DO-NOT-USE-AB"],
    );
    check(system(|t| t.digest = vec![0xFF; 32], 0), &["AVB-DIGEST-BLANK"]);
    check(system(|t| t.salt.clear(), 0), &["AVB-SALT-MISSING"]);
    check(system(|t| t.flags = 2, 1), &["AVB-HASHTREE-CHECK-ONCE"]);
    check(system(|t| t.flags = 8, 1), &["AVB-FLAGS-UNKNOWN"]);
    check(
        system(
            |t| {
                t.tree_offset = 0;
                t.tree_size = 0;
            },
            0,
        ),
        &["AVB-HASHTREE-NOT-STORED"],
    );
    let without_tree = |blocks: u64| {
        move |s: &mut Spec| {
            let mut tree = Hashtree::system();
            tree.image_size = blocks * 4096;
            tree.tree_offset = tree.image_size;
            tree.tree_size = 0;
            s.descriptors[1] = tree.build();
        }
    };
    check(without_tree(1), &[]);
    check(without_tree(2), &["AVB-HASHTREE-NOT-STORED"]);
    check(system(|t| t.image_size = 0, 0), &["AVB-COVERS-NOTHING"]);
}

#[test]
fn hashtree_version_and_geometry() {
    let changes: [fn(&mut Hashtree); 9] = [
        |t| t.version = 2,
        |t| t.data_block = 0,
        |t| t.data_block = 1000,
        |t| t.hash_block = 256,
        |t| t.image_size -= 1,
        |t| t.tree_offset += 1,
        |t| t.tree_offset -= 4096,
        |t| t.tree_size += 1,
        |t| t.tree_offset = u64::MAX - 4095,
    ];
    for change in changes {
        let mut tree = Hashtree::system();
        change(&mut tree);
        check(|s| s.descriptors[1] = tree.build(), &["AVB-HASHTREE-GEOMETRY"]);
    }
    let old = Hashtree { version: 0, ..Hashtree::system() };
    check(|s| s.descriptors[1] = old.build(), &["AVB-HASHTREE-VERSION"]);
}

#[test]
fn properties_and_unknown_descriptors() {
    check(|s| s.descriptors.push(property(b"key", b"value")), &[]);
    check(|s| s.descriptors.push(descriptor(5, &[&[1; 8]])), &["AVB-DESCRIPTOR-UNKNOWN"]);

    let mut long = property(b"key", b"value");
    put64(&mut long, 24, 1000);
    check(|s| s.descriptors.push(long), &["AVB-PROPERTY-MALFORMED"]);
    // Fixed part 32, key 3, so the NUL of the key is byte 35.
    let mut open = property(b"key", b"value");
    open[35] = b'!';
    check(|s| s.descriptors.push(open), &["AVB-PROPERTY-TERMINATOR"]);
}

#[test]
fn reserved_bytes_of_descriptors() {
    // First and last reserved byte of hash, hashtree and chain descriptors, and padding.
    let hash = Hash::boot().build();
    let tree = Hashtree::system().build();
    let cases: [(usize, Vec<u8>, &[usize]); 2] =
        [(0, hash, &[72, 131]), (1, tree, &[120, 179, 250, 255])];
    for (index, bytes, positions) in cases {
        for position in positions {
            let mut bytes = bytes.clone();
            bytes[*position] = 1;
            check(|s| s.descriptors[index] = bytes, &["AVB-RESERVED-NONZERO"]);
        }
    }
    for position in [32, 91] {
        let mut bytes = chain("vendor", 1, 0, &rsa_key());
        bytes[position] = 1;
        check(
            |s| s.descriptors.push(bytes),
            &["AVB-RESERVED-NONZERO", "AVB-CHAIN-NOT-FOLLOWED"],
        );
    }
    let mut padded = cmdline(0, b"enforcing=1");
    padded[24 + 11] = 1;
    check(|s| s.descriptors.push(padded), &["AVB-RESERVED-NONZERO"]);
}

#[test]
fn damaged_descriptors() {
    let mut malformed = Hash::named("dtbo").build();
    put32(&mut malformed, 64, 33);
    check(|s| s.descriptors.push(malformed), &["AVB-DESCRIPTOR-MALFORMED"]);
    check(|s| s.descriptors.push(vec![0; 8]), &["AVB-DESCRIPTORS-DAMAGED"]);

    // A wrong length at the start hides everything.
    let mut spec = Spec::clean();
    spec.descriptors[0][15] ^= 1;
    let report = judge_as(ImageRole::TopLevel, &spec);
    assert_eq!(
        codes(&report),
        ["AVB-NOTHING-COVERED", "AVB-PARTITION-NOT-COVERED", "AVB-DESCRIPTORS-DAMAGED"]
    );
    let entry = report.iter().find(|entry| entry.finding() == Finding::PartitionNotCovered);
    let entry = entry.unwrap();
    assert_eq!((entry.count(), entry.place()), (2, Place::Expected(0)));
}

#[test]
fn number_of_descriptors() {
    let fill = |s: &mut Spec, total: usize| {
        while s.descriptors.len() < total {
            s.descriptors.push(property(b"key", b"value"));
        }
    };
    check(|s| fill(s, MAX_DESCRIPTORS), &[]);
    check(|s| fill(s, MAX_DESCRIPTORS + 1), &["AVB-DESCRIPTORS-LIMIT"]);
    // What is behind the limit is not judged and does not count as cover.
    check(
        |s| {
            let system = s.descriptors.remove(1);
            fill(s, MAX_DESCRIPTORS);
            s.descriptors.push(system);
        },
        &["AVB-PARTITION-NOT-COVERED", "AVB-DESCRIPTORS-LIMIT"],
    );
}

#[test]
fn expected_partitions() {
    let spec = Spec::clean();
    let input = spec.build();
    let judge = |partitions: &[ExpectedPartition<'_>]| {
        let key = rsa_key();
        let policy = Policy::new(ImageRole::TopLevel)
            .with_minimum_rollback_index(5)
            .with_expected_key(&key)
            .with_expected_partitions(partitions);
        codes(&report(&input, &policy))
    };
    use CheckedBy::{Bootloader, OperatingSystem};
    assert_eq!(
        judge(&[ExpectedPartition::new("vendor", OperatingSystem)]),
        ["AVB-PARTITION-NOT-COVERED"]
    );
    assert_eq!(
        judge(&[ExpectedPartition::new("Boot", Bootloader)]),
        ["AVB-PARTITION-NOT-COVERED"]
    );
    assert_eq!(
        judge(&[ExpectedPartition::new("boot", OperatingSystem)]),
        ["AVB-PARTITION-WRONG-KIND"]
    );
    assert_eq!(
        judge(&[ExpectedPartition::new("system", Bootloader)]),
        ["AVB-PARTITION-WRONG-KIND"]
    );
    assert_eq!(judge(&[]), ["AVB-PARTITIONS-NOT-COMPARED"]);
}

#[test]
fn a_chain_descriptor_covers_either_stage() {
    let replace = |s: &mut Spec| {
        s.descriptors =
            vec![chain("boot", 1, 0, &rsa_key()), chain("system", 2, 0, &rsa_key())];
    };
    check(replace, &["AVB-CHAIN-NOT-FOLLOWED"]);
    // Not in a chained structure, where libavb rejects it.
    check_as(
        ImageRole::Chained,
        replace,
        &["AVB-PARTITION-WRONG-KIND", "AVB-CHAIN-NOT-TOP-LEVEL", "AVB-CHAIN-NOT-FOLLOWED"],
    );
}

#[test]
fn a_structure_without_partitions() {
    check(
        |s| s.descriptors = vec![property(b"key", b"value")],
        &["AVB-NOTHING-COVERED", "AVB-PARTITION-NOT-COVERED"],
    );
}

#[test]
fn chained_structures_are_not_judged_as_top_level() {
    check_as(ImageRole::Chained, |_| {}, &[]);
    check_as(ImageRole::Chained, |s| s.flags = 2, &["AVB-FLAGS-IN-CHAINED"]);
    check_as(
        ImageRole::Chained,
        |s| {
            s.location = 1;
            s.minor = 2;
        },
        &["AVB-ROLLBACK-LOCATION-IGNORED"],
    );
    let report = judge_as(ImageRole::Chained, &Spec::unsigned());
    assert_eq!(codes(&report), ["AVB-ALGORITHM-NONE"]);
}

#[test]
fn embedded_structures_are_normally_unsigned() {
    let judge = |spec: &Spec| codes(&judge_as(ImageRole::Embedded, spec));
    let unsigned = Spec { rollback_index: 0, ..Spec::unsigned() };
    assert_eq!(judge(&unsigned), ["AVB-EMBEDDED-NOT-READ"]);
    let flags = Spec { flags: 1, ..Spec::unsigned() };
    assert_eq!(judge(&flags), ["AVB-FLAGS-IGNORED", "AVB-EMBEDDED-NOT-READ"]);
    // A signature in it is not mentioned as if it counted.
    let report = judge_as(ImageRole::Embedded, &Spec::clean());
    assert!(!report.contains(Finding::SignatureNotVerified));
}

#[test]
fn footers() {
    let policy = Policy::new(ImageRole::Chained);
    let judge = |input: &[u8]| assess(&parse_partition(input).unwrap(), &policy);
    let vbmeta = Spec::clean().build();
    let clean = partition(&vbmeta);
    let without = report(&vbmeta, &policy);
    assert_eq!(judge(&clean), without);

    let footer = clean.len() - 64;
    let mut reaches_in = clean.clone();
    put64(&mut reaches_in, footer + 12, 4097);
    let report = judge(&reaches_in);
    let entry = report.iter().find(|entry| entry.code() == "AVB-FOOTER-GEOMETRY").unwrap();
    assert_eq!(entry.place(), Place::Footer(12));

    let mut reserved = clean.clone();
    reserved[footer + 63] = 1;
    let report = judge(&reserved);
    let entry = report.iter().find(|entry| entry.code() == "AVB-RESERVED-NONZERO").unwrap();
    assert_eq!(entry.place(), Place::Footer(63));
    // The same in two steps.
    let footer = parse_footer(&reserved, reserved.len() as u64).unwrap();
    let image = parse_vbmeta(&vbmeta).unwrap().with_footer(footer);
    assert_eq!(assess(&image, &policy), report);

    let mut plain = vbmeta;
    plain.resize(8192, 0);
    assert!(codes(&judge(&plain)).contains(&"AVB-FOOTER-MISSING"));
}

#[test]
fn command_lines() {
    let add = |flags, text: &'static [u8]| {
        move |s: &mut Spec| s.descriptors.push(cmdline(flags, text))
    };
    check(add(0, b""), &[]);
    check(add(0, b"androidboot.veritymode=logging"), &["AVB-CMDLINE-VERITY-WEAK"]);
    check(add(0, b"androidboot.veritymode=eio"), &["AVB-CMDLINE-VERITY-FIXED"]);
    check(add(0, b"androidboot.veritymode=what"), &["AVB-CMDLINE-VALUE-UNCLEAR"]);
    check(add(0, b"check_at_most_once"), &["AVB-CMDLINE-CHECK-ONCE"]);
    check(add(0, b"androidboot.selinux=permissive"), &["AVB-CMDLINE-SELINUX-OFF"]);
    check(add(0, b"enforcing=08"), &["AVB-CMDLINE-VALUE-UNCLEAR"]);
    check(add(0, b"enforcing=2"), &["AVB-CMDLINE-VALUE-UNCLEAR"]);
    check(add(0, b"enforcing=1"), &[]);
    check(
        add(0, b"systemd.verity_root_options=ignore-corruption"),
        &["AVB-CMDLINE-VERITY-WEAK"],
    );
    check(add(0, b"Ignore_Corruption"), &["AVB-CMDLINE-VERITY-WEAK"]);
    check(add(0, b"init=/bin/sh"), &["AVB-CMDLINE-SHELL"]);
    check(add(0, b"init=/init"), &["AVB-CMDLINE-INIT"]);
    check(add(0, b"init=/sbin/vendor"), &["AVB-CMDLINE-INIT-REPLACED"]);
    check(add(0, b"selinux=no"), &["AVB-CMDLINE-VALUE-UNCLEAR"]);
    check(add(0, b"a=\"b"), &["AVB-CMDLINE-QUOTE-OPEN", "AVB-CMDLINE-OTHER"]);
    // Not used with the flags of this header.
    check(add(2, b"a=\"b"), &["AVB-CMDLINE-INACTIVE", "AVB-CMDLINE-OTHER"]);
    check(add(0, b"androidboot.flash.locked=1"), &["AVB-CMDLINE-STATE-CLAIM"]);
    check(add(0, b"quiet"), &["AVB-CMDLINE-OTHER"]);
    check(add(0, b"quiet\xFF"), &["AVB-CMDLINE-ENCODING", "AVB-CMDLINE-OTHER"]);
    // What is behind a NUL is judged as well.
    check(add(0, b"\0init=/bin/sh"), &["AVB-CMDLINE-SHELL", "AVB-CMDLINE-NUL"]);
    check(add(4, b""), &["AVB-FLAGS-UNKNOWN"]);
    assert_eq!(
        place(
            |s| s.descriptors.insert(0, cmdline(0, b"quiet selinux=0")),
            Finding::CmdlineSelinuxOff
        ),
        Place::Offset(FIRST + 24 + 6)
    );
    // The place is the one of the quote, not of its word.
    assert_eq!(
        place(
            |s| s.descriptors.insert(0, cmdline(0, b"quiet a=\"b c")),
            Finding::CmdlineQuoteOpen
        ),
        Place::Offset(FIRST + 24 + 8)
    );
}

#[test]
fn command_lines_for_the_other_state_of_the_hashtree() {
    let add = |header, flags| {
        move |s: &mut Spec| {
            s.flags = header;
            s.descriptors.push(cmdline(flags, b"selinux=0 quiet"));
        }
    };
    let inactive = ["AVB-CMDLINE-INACTIVE", "AVB-CMDLINE-OTHER"];
    let active = ["AVB-CMDLINE-SELINUX-OFF", "AVB-CMDLINE-OTHER"];
    check(add(0, 1), &active);
    check(add(0, 2), &inactive);
    let disabled = "AVB-FLAG-HASHTREE-DISABLED";
    check(add(1, 1), &[disabled, inactive[0], inactive[1]]);
    check(add(1, 2), &[disabled, active[0], active[1]]);
    // A chained structure does not know the flags that count.
    check_as(ImageRole::Chained, add(0, 2), &active);
}
