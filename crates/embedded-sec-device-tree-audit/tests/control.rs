//! The control tree of U-Boot: keys, pre-load signature, `/config`.

mod common;

use common::{codes, detail, exercise, found, good_control, good_linux, key, MINUS_ONE, N};
use embedded_sec_device_tree_audit::{
    audit, Context, DeviceStage, Enforcement, FindingKind, Purpose, Required, Severity,
};

const CONTROL: Purpose = Purpose::ControlTree;

fn control_codes(tree: &N) -> Vec<&'static str> {
    codes(tree, CONTROL)
}

fn enforcement(tree: &N) -> Enforcement {
    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    report.enforcement()
}

/// The good tree with other keys.
fn with_keys(keys: &[N]) -> N {
    let mut tree = good_control();
    tree.at("signature").children = keys.to_vec();
    tree
}

#[test]
fn a_good_tree_still_does_not_prove_anything() {
    let tree = good_control();
    assert_eq!(control_codes(&tree), ["DTA-020"]);
    assert_eq!(enforcement(&tree), Enforcement::Configurations);

    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert!(report.is_complete());
    assert_eq!(report.highest_severity(), Some(Severity::Info));
    assert_eq!(report.boot_delay(), Some(-2));
    let only = report.keys().next().unwrap();
    assert_eq!(only.name().as_str(), Some("key-dev"));
    assert_eq!(only.required(), Required::Configuration);
    assert_eq!(only.rsa_bits(), Some(2048));
    assert_eq!(only.algorithm().value().unwrap().as_bytes(), b"sha256,rsa2048");
}

#[test]
fn missing_keys_matter_only_in_a_control_tree() {
    let mut tree = good_control();
    tree.children.retain(|child| child.name != "signature");
    assert_eq!(control_codes(&tree), ["DTA-011"]);
    assert_eq!(enforcement(&tree), Enforcement::Nothing);
    assert!(!codes(&tree, Purpose::LinuxTree).contains(&"DTA-011"));

    let empty = with_keys(&[]);
    assert_eq!(control_codes(&empty), ["DTA-011"]);
}

#[test]
fn the_other_purpose_is_mentioned() {
    let dtb = good_control().dtb();
    let report = audit(&dtb, Purpose::LinuxTree, &Context::new()).unwrap();
    assert_eq!(
        detail(&report, FindingKind::OtherPurposeNotJudged),
        (Severity::Info, 1, None, "/signature".into())
    );
    assert_eq!(report.enforcement(), Enforcement::Unknown);
    assert_eq!(report.boot_delay(), None);

    let mut both = good_control();
    both.children.extend(good_linux().children);
    let dtb = both.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert_eq!(detail(&report, FindingKind::OtherPurposeNotJudged).3, "/chosen");
    let report = audit(&dtb, Purpose::Both, &Context::new()).unwrap();
    assert!(report.finding(FindingKind::OtherPurposeNotJudged).is_none());
}

#[test]
fn a_key_that_nobody_requires() {
    let tree = with_keys(&[key("key-a"), key("key-b")]);
    assert_eq!(control_codes(&tree), ["DTA-012"]);
    assert_eq!(enforcement(&tree), Enforcement::Nothing);
}

#[test]
fn keys_for_images_only() {
    let tree = with_keys(&[key("key-a").text("required", "image")]);
    assert_eq!(control_codes(&tree), ["DTA-013", "DTA-020"]);
    assert_eq!(enforcement(&tree), Enforcement::ImagesOnly);
}

#[test]
fn a_value_that_u_boot_ignores() {
    let tree = with_keys(&[key("key-a").text("required", "configuration")]);
    assert_eq!(control_codes(&tree), ["DTA-012", "DTA-014"]);
    assert_eq!(enforcement(&tree), Enforcement::Nothing);
    // Without a NUL, the end of the text is not known.
    let tree = with_keys(&[key("key-a").prop("required", b"conf")]);
    assert_eq!(control_codes(&tree), ["DTA-008", "DTA-012", "DTA-014"]);
    assert_eq!(enforcement(&tree), Enforcement::Unknown);
    // `strcmp` stops at the first NUL.
    let tree = with_keys(&[key("key-a").prop("required", b"conf\0image\0")]);
    assert_eq!(control_codes(&tree), ["DTA-008", "DTA-020"]);
}

#[test]
fn optional_keys_next_to_a_required_one() {
    let tree = with_keys(&[
        key("key-a"),
        key("key-b").text("required", "conf"),
        key("key-c"),
    ]);
    assert_eq!(control_codes(&tree), ["DTA-015", "DTA-020"]);
    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert_eq!(
        detail(&report, FindingKind::KeyNotRequired),
        (Severity::Info, 2, None, "/signature/key-a".into())
    );
}

#[test]
fn required_mode() {
    let two = [key("key-a").text("required", "conf"), key("key-b").text("required", "conf")];
    let mut tree = with_keys(&two);
    assert_eq!(control_codes(&tree), ["DTA-020"]);
    tree.at("signature").set_text("required-mode", "all");
    assert_eq!(control_codes(&tree), ["DTA-020"]);
    tree.at("signature").set_text("required-mode", "any");
    assert_eq!(control_codes(&tree), ["DTA-016", "DTA-020"]);
    tree.at("signature").set_text("required-mode", "one");
    assert_eq!(control_codes(&tree), ["DTA-017", "DTA-020"]);

    let mut tree = with_keys(&two[..1]);
    tree.at("signature").set_text("required-mode", "any");
    assert_eq!(control_codes(&tree), ["DTA-020"]);
}

#[test]
fn unusable_keys() {
    let changes: [fn(&mut N); 6] = [
        |key| key.remove("algo"),
        |key| key.set_text("algo", "sha256"),
        |key| key.set_text("algo", "sha256,rsa4096"),
        |key| key.set_text("algo", "sm3_256,rsa2048"),
        |key| key.remove("rsa,modulus"),
        |key| key.set("rsa,exponent", &[]),
    ];
    for change in changes {
        let mut tree = good_control();
        change(tree.at("signature/key-dev"));
        assert_eq!(control_codes(&tree), ["DTA-018", "DTA-020"]);
    }
}

#[test]
fn weak_keys() {
    let mut tree = good_control();
    tree.at("signature/key-dev").set_text("algo", "sha1,rsa2048");
    assert_eq!(control_codes(&tree), ["DTA-019", "DTA-020"]);
    let key = tree.at("signature/key-dev");
    key.set_text("algo", "sha256,rsa1024");
    key.set_cell("rsa,num-bits", 1024);
    assert_eq!(control_codes(&tree), ["DTA-019", "DTA-020"]);
}

#[test]
fn an_elliptic_curve_key() {
    let ecdsa = N::new("key-ec")
        .text("algo", "sha256,ecdsa256")
        .text("required", "conf")
        .text("ecdsa,curve", "prime256v1")
        .prop("ecdsa,x-point", &[1; 32])
        .prop("ecdsa,y-point", &[2; 32]);
    assert_eq!(control_codes(&with_keys(&[ecdsa])), ["DTA-020"]);
}

#[test]
fn the_first_of_two_nodes_counts() {
    // libfdt finds `signature@0` when it looks for `signature`.
    let mut tree = good_control();
    tree.children.insert(0, N::new("signature@0"));
    assert_eq!(control_codes(&tree), ["DTA-006", "DTA-011"]);
    assert_eq!(enforcement(&tree), Enforcement::Unknown);

    let mut tree = good_control();
    tree.children.push(N::new("signature"));
    assert_eq!(control_codes(&tree), ["DTA-006", "DTA-020"]);
    assert_eq!(enforcement(&tree), Enforcement::Unknown);
}

#[test]
fn the_first_of_two_properties_counts() {
    let twice = key("key-a").text("required", "no").text("required", "conf");
    let tree = with_keys(&[twice]);
    assert_eq!(control_codes(&tree), ["DTA-007", "DTA-012", "DTA-014"]);
    assert_eq!(enforcement(&tree), Enforcement::Unknown);
}

#[test]
fn a_requirement_behind_a_subnode_does_not_exist() {
    let mut hidden = key("key-a").child(N::new("x"));
    hidden.late.push(("required".into(), b"conf\0".to_vec()));
    let tree = with_keys(&[hidden]);
    assert_eq!(control_codes(&tree), ["DTA-004", "DTA-012"]);
    assert_eq!(enforcement(&tree), Enforcement::Unknown);
}

#[test]
fn pre_load_signature() {
    let with = |sig: N| {
        let mut tree = good_control();
        tree.children.push(N::new("image").child(N::new("pre-load").child(sig)));
        control_codes(&tree)
    };
    assert_eq!(with(N::new("sig").text("mandatory", "yes")), ["DTA-020", "DTA-021"]);
    assert_eq!(with(N::new("sig").text("mandatory", "no")), ["DTA-020", "DTA-022"]);
    assert_eq!(with(N::new("sig")), ["DTA-020", "DTA-022"]);
    assert_eq!(with(N::new("other")), ["DTA-020"]);
}

#[test]
fn boot_delay_and_context() {
    let severity = |delay: u32, context: Context| {
        let mut tree = good_control();
        tree.at("config").set_cell("bootdelay", delay);
        let dtb = tree.dtb();
        let report = audit(&dtb, CONTROL, &context).unwrap();
        exercise(&report);
        found(&report)[1..].to_vec()
    };
    let any = Context::new();
    let development = any.with_stage(DeviceStage::Development);
    assert_eq!(severity(0, any), [("DTA-023", Severity::Medium)]);
    assert_eq!(severity(3, any.with_keyed_autoboot(true)), [("DTA-023", Severity::Low)]);
    assert_eq!(severity(3, any.with_keyed_autoboot(false)), [("DTA-023", Severity::High)]);
    assert_eq!(severity(3, development), [("DTA-023", Severity::Info)]);
    assert_eq!(severity(MINUS_ONE, any), [("DTA-024", Severity::High)]);
    assert_eq!(severity(MINUS_ONE, development), [("DTA-024", Severity::Info)]);
    assert_eq!(severity(0xffff_fffd, any), [("DTA-025", Severity::Medium)]);
}

#[test]
fn settings_that_are_missing_or_damaged() {
    let mut tree = good_control();
    tree.children.retain(|child| child.name != "config");
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-026", "DTA-030"]);

    let mut tree = good_control();
    tree.at("config").set("bootdelay", &[0xff, 0xfe]);
    tree.at("config").set_cell("load-environment", 1);
    assert_eq!(control_codes(&tree), ["DTA-008", "DTA-020", "DTA-026", "DTA-030"]);

    // U-Boot takes the first four bytes of a longer value.
    let mut tree = good_control();
    tree.at("config").set("bootdelay", &[0, 0, 0, 5, 0, 0, 0, 0]);
    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert_eq!(report.boot_delay(), Some(5));
    assert!(report.finding(FindingKind::PropertyMalformed).is_some());
}

#[test]
fn a_config_node_that_not_every_build_finds() {
    let mut tree = good_control();
    tree.at("config").name = "config@0".into();
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-026", "DTA-030"]);
    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert_eq!(report.boot_delay(), None);
}

#[test]
fn boot_commands() {
    let mut tree = good_control();
    tree.at("config").set_text("bootcmd", "run SYNTHETIC_COMMAND");
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-027"]);
    let dtb = tree.dtb();
    let report = audit(&dtb, CONTROL, &Context::new()).unwrap();
    assert!(report.findings().all(|finding| !finding.to_string().contains("SYNTHETIC")));
    assert!(!format!("{report:?}").contains("SYNTHETIC"));

    // An empty command does nothing, and the prompt follows.
    tree.at("config").set_text("bootcmd", "");
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-024", "DTA-027"]);
}

#[test]
fn secure_boot_command() {
    let mut tree = good_control();
    tree.at("config").set_cell("bootsecure", 1);
    tree.at("config").set_cell("bootdelay", 3);
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-028", "DTA-029"]);
    tree.at("config").set_text("bootcmd", "vboot_synthetic");
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-027", "DTA-028"]);
    tree.at("config").set_cell("bootsecure", 0);
    assert_eq!(control_codes(&tree), ["DTA-020", "DTA-023", "DTA-027"]);
}
