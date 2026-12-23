//! Which modules are loaded, and in which order.

use crate::access;
use crate::config::{Config, GLOBAL};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::handlers;
use crate::options::{self, Module, NamedModule, Opt};
use crate::policy::Policy;

/// Reads the list of modules. Everything else needs it.
pub(crate) fn read(config: &mut Config<'_>, policy: &Policy<'_>, report: &mut dyn Report) {
    config.adds_modules = config.is_on(Opt::CompatLoad, GLOBAL, true) == Some(true);
    let mut positions = [None; Module::COUNT];
    let mut lacks_auth = false;
    for (index, (entry, place)) in config.entries(Opt::Modules, GLOBAL).enumerate() {
        // Variables have a finding already.
        let Some(name) = entry.value.text() else {
            continue;
        };
        let auth = Module::Auth.index();
        let has_auth = positions.get(auth).copied().flatten().is_some();
        if name.raw().starts_with(b"mod_authn_") && !has_auth {
            lacks_auth = true;
        }
        match options::module(name.raw()) {
            NamedModule::Known(module) => {
                if let Some(slot) = positions.get_mut(module.index()) {
                    *slot = slot.or(Some(index + 1));
                }
            }
            NamedModule::Removed(patch) => {
                if policy.may_be_since(patch) {
                    let kind = FindingKind::OptionRemoved;
                    report.add(
                        Finding::new(Severity::Medium, kind)
                            .at(place)
                            .option(Opt::Modules.name()),
                    );
                }
            }
            NamedModule::Unknown => {
                let kind = FindingKind::ModuleUnknown;
                report.add(
                    Finding::new(Severity::Low, kind)
                        .at(place)
                        .option(Opt::Modules.name()),
                );
            }
        }
    }
    if lacks_auth && config.adds_modules {
        // lighttpd puts it in front of all others.
        if let Some(slot) = positions.get_mut(Module::Auth.index()) {
            *slot = Some(0);
        }
    }
    config.set_positions(positions);
    config.trusts_everyone = access::trusts_everyone(config);
}

pub(crate) fn audit(config: &Config<'_>, report: &mut dyn Report) {
    for module in Module::ALL {
        let Some(used) = config.module_use(*module) else {
            continue;
        };
        if config.is_loaded(*module) {
            continue;
        }
        let (severity, kind) = match module {
            Module::Tls if config.adds_modules => (Severity::Low, FindingKind::TlsModuleImplicit),
            Module::Access | Module::Auth | Module::Tls => {
                (Severity::High, FindingKind::ModuleMissing)
            }
            // Files are sent as text instead of being run, headers are missing, or
            // nobody can log in.
            Module::AuthnFile
            | Module::AuthnLdap
            | Module::AuthnDbi
            | Module::AuthnGssapi
            | Module::AuthnPam
            | Module::AuthnSasl
            | Module::Cgi
            | Module::Fastcgi
            | Module::Scgi
            | Module::Setenv => (Severity::Medium, FindingKind::ModuleMissing),
            _ => (Severity::Low, FindingKind::ModuleMissing),
        };
        report.add(
            Finding::new(severity, kind)
                .at(used.place)
                .option(used.option),
        );
    }

    let protections = [
        (Module::Auth, Opt::AuthRequire),
        (Module::Access, Opt::AccessDeny),
    ];
    for module in Module::ALL {
        let Some(used) = config.module_use(*module) else {
            continue;
        };
        let is_late = match module {
            Module::Fastcgi => handlers::skips_local_check(config, Opt::FastcgiServer),
            Module::Scgi => handlers::skips_local_check(config, Opt::ScgiServer),
            _ => true,
        };
        let protection = protections
            .iter()
            .filter(|(protection, _)| is_late && config.answers_before(*module, *protection))
            .find_map(|(_, option)| config.settings_of(*option).next());
        if let Some(protection) = protection {
            report.add(
                Finding::new(Severity::High, FindingKind::ModuleOrder)
                    .at(used.place)
                    .option(used.option)
                    .related(Some(protection.place)),
            );
        }
    }
}
