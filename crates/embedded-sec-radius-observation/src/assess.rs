//! The rules that turn a packet into findings.

use crate::context::{Context, Direction, Service, Transport};
use crate::finding::{Finding, Item, Method};
use crate::packet::{Code, MAX_STANDARD_LEN};
use crate::{Identity, Packet, Summary};

/// Reads a payload and reports everything about it.
///
/// A payload that cannot be read gives [`Finding::Malformed`] and nothing else.
/// See [`evaluate`] for a packet that is already parsed.
pub fn assess(payload: &[u8], context: &Context, mut sink: impl FnMut(Finding)) {
    match Packet::parse(payload) {
        Ok(packet) => evaluate(&packet, context, sink),
        Err(error) => sink(Finding::Malformed(error)),
    }
}

/// Reports everything about a packet.
///
/// The sink is called once per finding, at most 40 times, in no order of
/// importance.
pub fn evaluate(packet: &Packet<'_>, context: &Context, mut sink: impl FnMut(Finding)) {
    let summary = Summary::of(packet);
    framing(packet, context, &mut sink);
    message_authenticator(packet.code(), &summary, context, &mut sink);
    methods(packet.code(), &summary, context, &mut sink);
    secrets(packet.code(), &summary, context, &mut sink);
    privacy(&summary, context, &mut sink);
    oddities(&summary, &mut sink);
}

/// Header, direction, port and transport.
fn framing(packet: &Packet<'_>, context: &Context, sink: &mut impl FnMut(Finding)) {
    let code = packet.code();
    if packet.trailing_len() > 0 {
        sink(Finding::TrailingBytes {
            count: packet.trailing_len(),
        });
    }
    if packet.packet_len() > MAX_STANDARD_LEN {
        sink(Finding::Oversize {
            length: packet.packet_len(),
        });
    }
    if let Code::Other(code) = code {
        sink(Finding::CodeNotAssessed { code });
    }
    if let Some(expected) = code.direction() {
        if context.direction != Direction::Unknown && context.direction != expected {
            sink(Finding::WrongDirection { code });
        }
    }
    if let (Some(ports), Some(is_request)) = (context.ports, code.is_request()) {
        let port = if is_request {
            ports.destination
        } else {
            ports.source
        };
        let belongs = Service::from_port(port).and_then(|service| code.belongs_to(service));
        if belongs == Some(false) {
            sink(Finding::UnexpectedPort { code, port });
        }
    }
    let exposure = context.exposure();
    if exposure.is_plain() {
        sink(Finding::PlainTransport { exposure });
    }
}

/// Everything about type 80, and the timestamp of CoA and Disconnect.
fn message_authenticator(
    code: Code,
    summary: &Summary,
    context: &Context,
    sink: &mut impl FnMut(Finding),
) {
    let exposure = context.exposure();
    let found = &summary.message_authenticator;
    let is_dynamic = matches!(code, Code::CoaRequest | Code::DisconnectRequest);

    if is_dynamic && exposure.is_exposed() && !summary.event_timestamp {
        sink(Finding::DynamicAuthorizationWithoutTimestamp { code });
    }

    if context.transport == Transport::RadiusV11 {
        if found.count > 0 {
            sink(Finding::MessageAuthenticatorNotAllowed);
        }
        return;
    }

    if found.count > 1 {
        sink(Finding::MessageAuthenticatorRepeated { count: found.count });
    }
    if found.wrong_length > 0 {
        sink(Finding::MessageAuthenticatorLength {
            count: found.wrong_length,
        });
    }

    let is_access = code == Code::AccessRequest || code.is_access_response();
    if found.is_present() {
        // Position matters only for the packets of an Access-Request exchange
        // (draft section 4), and not over TLS.
        if exposure.is_plain() && !found.is_first {
            if code == Code::AccessRequest {
                sink(Finding::RequestMessageAuthenticatorNotFirst);
            } else if code.is_access_response() {
                sink(Finding::ResponseMessageAuthenticatorNotFirst { code, exposure });
            }
        }
        return;
    }

    if code == Code::StatusServer {
        sink(Finding::StatusServerWithoutMessageAuthenticator);
    } else if summary.methods.eap && code != Code::AccountingRequest {
        // Also over TLS: RFC 3579 makes no exception. Section 3.3 forbids both
        // attributes in Accounting-Request, so there EAP is misplaced instead.
        sink(Finding::EapWithoutMessageAuthenticator { code, exposure });
    } else if exposure.is_plain() {
        if code == Code::AccessRequest {
            sink(Finding::RequestWithoutMessageAuthenticator { exposure });
        } else if code.is_access_response() {
            sink(Finding::ResponseWithoutMessageAuthenticator { code, exposure });
        } else if is_dynamic {
            sink(Finding::DynamicAuthorizationWithoutMessageAuthenticator { code });
        }
    }
    if is_access && exposure.is_plain() && summary.proxy_states > 0 {
        sink(Finding::ProxyStateWithoutMessageAuthenticator { code, exposure });
    }
}

/// Authentication methods.
fn methods(code: Code, summary: &Summary, context: &Context, sink: &mut impl FnMut(Finding)) {
    let exposure = context.exposure();
    let methods = &summary.methods;
    for (present, method) in [
        (methods.user_password, Method::UserPassword),
        (methods.chap, Method::Chap),
        (methods.arap, Method::Arap),
        (methods.digest, Method::Digest),
    ] {
        if present && exposure.is_exposed() {
            sink(Finding::WeakMethod { method, exposure });
        }
    }
    // MS-CHAP also behind a protection: every proxy and server on the way gets
    // what is needed to find the password.
    if methods.ms_chap {
        sink(Finding::WeakMethod {
            method: Method::MsChap,
            exposure,
        });
    }
    if code == Code::AccessRequest {
        if methods.exclusive() > 1 {
            sink(Finding::MixedMethods);
        }
        if !methods.any() {
            sink(Finding::NoKnownMethod);
        }
    }
}

/// Keys, and passwords in the wrong packet type.
fn secrets(code: Code, summary: &Summary, context: &Context, sink: &mut impl FnMut(Finding)) {
    let keys = &summary.keys;
    if context.exposure().is_exposed() {
        for (present, item) in [
            (keys.tunnel_password, Item::TunnelPassword),
            (keys.mppe, Item::MppeKey),
            (keys.digest_ha1, Item::DigestHa1),
            (keys.pkm_auth_key, Item::PkmAuthKey),
        ] {
            if present {
                sink(Finding::KeyExposed { item });
            }
        }
    }

    if matches!(code, Code::Other(_)) {
        return;
    }
    let password_allowed = code == Code::AccessRequest;
    let key_allowed = matches!(code, Code::AccessAccept | Code::CoaRequest);
    let eap_allowed = !matches!(code, Code::AccountingRequest | Code::StatusServer);
    let name_allowed = code != Code::StatusServer;
    for (present, allowed, item) in [
        (summary.user_passwords > 0, password_allowed, Item::UserPassword),
        (summary.chap_passwords > 0, password_allowed, Item::ChapPassword),
        (keys.tunnel_password, key_allowed, Item::TunnelPassword),
        (keys.mppe, key_allowed, Item::MppeKey),
        (summary.methods.eap, eap_allowed, Item::EapMessage),
        (summary.user_names > 0, name_allowed, Item::UserName),
    ] {
        if present && !allowed {
            sink(Finding::Misplaced { item, code });
        }
    }
}

/// Readable identities.
fn privacy(summary: &Summary, context: &Context, sink: &mut impl FnMut(Finding)) {
    if !context.exposure().is_exposed() {
        return;
    }
    let identity = summary.identity;
    if matches!(identity, Identity::NotAnonymised | Identity::Unknown) {
        sink(Finding::IdentityVisible { identity });
    }
    if summary.identifiers.any() {
        sink(Finding::IdentifiersVisible(summary.identifiers));
    }
}

/// Repeated, broken and unknown attributes.
fn oddities(summary: &Summary, sink: &mut impl FnMut(Finding)) {
    for (count, item) in [
        (summary.user_names, Item::UserName),
        (summary.user_passwords, Item::UserPassword),
        (summary.chap_passwords, Item::ChapPassword),
    ] {
        if count > 1 {
            sink(Finding::Repeated { item, count });
        }
    }
    if summary.invalid.count > 0 {
        sink(Finding::InvalidAttributes {
            count: summary.invalid.count,
            first: summary.invalid.first,
        });
    }
    if summary.unassigned.count > 0 {
        sink(Finding::UnassignedAttributes {
            count: summary.unassigned.count,
            first: summary.unassigned.first,
        });
    }
    if summary.vendor_not_assessed.count > 0 {
        sink(Finding::VendorNotAssessed {
            count: summary.vendor_not_assessed.count,
            first_vendor: summary.vendor_not_assessed.first_vendor,
        });
    }
}
