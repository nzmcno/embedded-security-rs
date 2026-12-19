//! Report descriptor fixtures, commented per item. Offsets in the comments are
//! the byte offset of each item prefix.
#![allow(dead_code)]

/// Boot keyboard report descriptor transcribed from the example keyboard
/// report descriptor in Device Class Definition for HID 1.11, Appendix E.6;
/// its report layout is the boot keyboard report of Appendix B.1 (8-byte
/// input: modifiers, reserved, six key codes; 1-byte output: five LEDs plus
/// padding). 63 bytes, matching the wDescriptorLength (0x3F) of the
/// Appendix E example (E.4). Byte-for-byte checked against the HID 1.11 PDF
/// (Appendix E.6, page 69) by static reviewer-20 on 2026-12-19.
pub const BOOT_KEYBOARD: [u8; 63] = [
    0x05, 0x01, // @0  Usage Page (Generic Desktop)
    0x09, 0x06, // @2  Usage (Keyboard)
    0xA1, 0x01, // @4  Collection (Application)
    0x05, 0x07, // @6    Usage Page (Key Codes)
    0x19, 0xE0, // @8    Usage Minimum (224, Left Control)
    0x29, 0xE7, // @10   Usage Maximum (231, Right GUI)
    0x15, 0x00, // @12   Logical Minimum (0)
    0x25, 0x01, // @14   Logical Maximum (1)
    0x75, 0x01, // @16   Report Size (1)
    0x95, 0x08, // @18   Report Count (8)
    0x81, 0x02, // @20   Input (Data, Variable, Absolute)  ; modifier byte, 8 bits
    0x95, 0x01, // @22   Report Count (1)
    0x75, 0x08, // @24   Report Size (8)
    0x81, 0x01, // @26   Input (Constant)                  ; reserved byte, 8 bits
    0x95, 0x05, // @28   Report Count (5)
    0x75, 0x01, // @30   Report Size (1)
    0x05, 0x08, // @32   Usage Page (LEDs)
    0x19, 0x01, // @34   Usage Minimum (1, Num Lock)
    0x29, 0x05, // @36   Usage Maximum (5, Kana)
    0x91, 0x02, // @38   Output (Data, Variable, Absolute) ; LED report, 5 bits
    0x95, 0x01, // @40   Report Count (1)
    0x75, 0x03, // @42   Report Size (3)
    0x91, 0x01, // @44   Output (Constant)                 ; LED padding, 3 bits
    0x95, 0x06, // @46   Report Count (6)
    0x75, 0x08, // @48   Report Size (8)
    0x15, 0x00, // @50   Logical Minimum (0)
    0x25, 0x65, // @52   Logical Maximum (101)
    0x05, 0x07, // @54   Usage Page (Key Codes)
    0x19, 0x00, // @56   Usage Minimum (0)
    0x29, 0x65, // @58   Usage Maximum (101)
    0x81, 0x00, // @60   Input (Data, Array)               ; key array, 48 bits
    0xC0, // @62 End Collection
];

/// Three-button relative mouse (buttons, padding, X, Y). 50 bytes, 24 input
/// bits. Byte-for-byte identical to the example mouse report descriptor in
/// HID 1.11 Appendix E.10 (wItemLength 0x32 = 50 in Appendix E.8); checked by
/// static reviewer-20 on 2026-12-19.
pub const MOUSE: [u8; 50] = [
    0x05, 0x01, // @0  Usage Page (Generic Desktop)
    0x09, 0x02, // @2  Usage (Mouse)
    0xA1, 0x01, // @4  Collection (Application)
    0x09, 0x01, // @6    Usage (Pointer)
    0xA1, 0x00, // @8    Collection (Physical)
    0x05, 0x09, // @10     Usage Page (Button)
    0x19, 0x01, // @12     Usage Minimum (1)
    0x29, 0x03, // @14     Usage Maximum (3)
    0x15, 0x00, // @16     Logical Minimum (0)
    0x25, 0x01, // @18     Logical Maximum (1)
    0x95, 0x03, // @20     Report Count (3)
    0x75, 0x01, // @22     Report Size (1)
    0x81, 0x02, // @24     Input (Data, Variable, Absolute) ; 3 bits
    0x95, 0x01, // @26     Report Count (1)
    0x75, 0x05, // @28     Report Size (5)
    0x81, 0x01, // @30     Input (Constant)                 ; 5 bits
    0x05, 0x01, // @32     Usage Page (Generic Desktop)
    0x09, 0x30, // @34     Usage (X)
    0x09, 0x31, // @36     Usage (Y)
    0x15, 0x81, // @38     Logical Minimum (-127)
    0x25, 0x7F, // @40     Logical Maximum (127)
    0x75, 0x08, // @42     Report Size (8)
    0x95, 0x02, // @44     Report Count (2)
    0x81, 0x06, // @46     Input (Data, Variable, Relative) ; 16 bits
    0xC0, // @48   End Collection
    0xC0, // @49 End Collection
];

/// Synthetic composite: keyboard (report ID 1), consumer control (report
/// ID 2) and a vendor-defined page 0xFF00 feature channel (report ID 3).
/// 85 bytes.
pub const MULTI_REPORT: [u8; 85] = [
    0x05, 0x01, // @0  Usage Page (Generic Desktop)
    0x09, 0x06, // @2  Usage (Keyboard)
    0xA1, 0x01, // @4  Collection (Application)
    0x85, 0x01, // @6    Report ID (1)
    0x05, 0x07, // @8    Usage Page (Key Codes)
    0x19, 0xE0, // @10   Usage Minimum (224)
    0x29, 0xE7, // @12   Usage Maximum (231)
    0x15, 0x00, // @14   Logical Minimum (0)
    0x25, 0x01, // @16   Logical Maximum (1)
    0x75, 0x01, // @18   Report Size (1)
    0x95, 0x08, // @20   Report Count (8)
    0x81, 0x02, // @22   Input (Data, Variable, Absolute) ; 8 bits
    0x95, 0x06, // @24   Report Count (6)
    0x75, 0x08, // @26   Report Size (8)
    0x25, 0x65, // @28   Logical Maximum (101)
    0x19, 0x00, // @30   Usage Minimum (0)
    0x29, 0x65, // @32   Usage Maximum (101)
    0x81, 0x00, // @34   Input (Data, Array)              ; 48 bits
    0xC0, // @36 End Collection
    0x05, 0x0C, // @37 Usage Page (Consumer)
    0x09, 0x01, // @39 Usage (Consumer Control)
    0xA1, 0x01, // @41 Collection (Application)
    0x85, 0x02, // @43   Report ID (2)
    0x15, 0x00, // @45   Logical Minimum (0)
    0x26, 0xFF, 0x03, // @47 Logical Maximum (1023), 2-byte data
    0x19, 0x00, // @50   Usage Minimum (0)
    0x2A, 0xFF, 0x03, // @52 Usage Maximum (0x03FF), 2-byte data
    0x75, 0x10, // @55   Report Size (16)
    0x95, 0x01, // @57   Report Count (1)
    0x81, 0x00, // @59   Input (Data, Array)              ; 16 bits
    0xC0, // @61 End Collection
    0x06, 0x00, 0xFF, // @62 Usage Page (Vendor-defined 0xFF00)
    0x09, 0x01, // @65 Usage (0x01)
    0xA1, 0x01, // @67 Collection (Application)
    0x85, 0x03, // @69   Report ID (3)
    0x15, 0x00, // @71   Logical Minimum (0)
    0x26, 0xFF, 0x00, // @73 Logical Maximum (255), 2-byte data
    0x75, 0x08, // @76   Report Size (8)
    0x95, 0x3F, // @78   Report Count (63)
    0x09, 0x01, // @80   Usage (0x01)
    0xB1, 0x02, // @82   Feature (Data, Variable, Absolute) ; 504 bits
    0xC0, // @84 End Collection
];

/// `05 01 09 00 A1 01`: Usage Page (Generic Desktop), Usage (0), open an
/// Application collection. Prefix for small malformed cases (6 bytes).
pub const OPEN_APPLICATION: [u8; 6] = [0x05, 0x01, 0x09, 0x00, 0xA1, 0x01];
