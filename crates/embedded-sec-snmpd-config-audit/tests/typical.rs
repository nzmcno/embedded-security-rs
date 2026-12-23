//! Whole files.

mod common;

use common::config;

#[test]
fn a_file_like_the_usual_example() {
    let text = "agentAddress udp:127.0.0.1:1161
view systemonly included .1.3.6.1.2.1.1
view systemonly included .1.3.6.1.2.1.25.1
rocommunity public default -V systemonly
rouser authOnlyUser
trapsink localhost public
extend test1 /bin/echo Hello
master agentx
sysLocation Sitting on the Dock of the Bay
";
    assert_eq!(
        config(text),
        "medium COMMUNITY-READ 4, high COMMUNITY-PUBLISHED 4, medium SOURCE-EVERYONE 4, \
         info USER-READ 5, low USER-NO-PRIVACY 5, low WHOLE-TREE 5, \
         low TRAP-CLEAR-TEXT 6, medium TRAP-SHARES-COMMUNITY 6>4, \
         medium COMMAND 7, low AGENTX 8"
    );
}

#[test]
fn a_file_in_the_long_form() {
    let text = "com2sec local localhost example-1
com2sec station 192.0.2.0/24 example-2
group writers v1 local
group writers v2c local
group readers v2c station
view all included .1
access readers \"\" any noauth exact all none none
access writers \"\" any noauth exact all all none
";
    assert_eq!(
        config(text),
        "high COMMUNITY-WRITE 1>8, medium SOURCE-HOST-NAME 1, low WHOLE-TREE 1>8, \
         medium COMMUNITY-READ 2>7, low WHOLE-TREE 2>7, low LISTENS-DEFAULT 0"
    );
}

#[test]
fn a_file_for_encrypted_reading_only() {
    let text = "agentaddress udp:192.0.2.10:161
view monitoring included .1.3.6.1.2.1
rouser monitor priv -V monitoring
[snmp] disableSNMPv1 yes
[snmp] disableSNMPv2c yes
";
    assert_eq!(
        config(text),
        "info DEFAULT-PORT 1, info USER-READ 3, info VERSION-DISABLED 4, info VERSION-DISABLED 5"
    );
}
