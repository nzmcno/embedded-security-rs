//! What is served: status pages, WebDAV, directories, programs and backends.

use crate::access::{Exposure, Guard, Service};
use crate::config::{finding, Config, GLOBAL};
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::options::{Module, Opt};
use crate::policy::{Policy, Reach};
use crate::text::Str;
use crate::value::Value;

pub(crate) fn audit(
    config: &Config<'_>,
    policy: &Policy<'_>,
    guard: &Guard<'_, '_>,
    report: &mut dyn Report,
) {
    status(config, guard, report);
    webdav(config, guard, report);
    listings(config, guard, report);
    cgi(config, guard, report);
    for (module, option) in [
        (Module::Fastcgi, Opt::FastcgiServer),
        (Module::Scgi, Opt::ScgiServer),
        (Module::Proxy, Opt::ProxyServer),
    ] {
        if config.may_be_loaded(module) {
            backends(config, policy, option, report);
        }
    }
    includes(config, report);
    home_directories(config, guard, report);
    roots(config, policy, report);
    served_secrets(config, report);
    links(config, report);
}

/// A service whose URL depends on the condition it stands in.
fn service<'a>(config: &Config<'a>, module: Module, context: u8) -> Service<'a> {
    Service {
        module,
        context,
        start: config.url_start(context),
        is_exact: false,
    }
}

fn status(config: &Config<'_>, guard: &Guard<'_, '_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Status) {
        return;
    }
    for option in [
        Opt::StatusUrl,
        Opt::StatusConfigUrl,
        Opt::StatusStatisticsUrl,
    ] {
        for setting in config.settings_of(option) {
            let url: &[u8] = match setting.value.text() {
                Some(url) if url.is_blank() => continue,
                Some(url) => url.raw(),
                // Not known, but there is one.
                None => b"",
            };
            let exposure = guard.exposure(&Service {
                module: Module::Status,
                context: setting.context,
                start: url,
                is_exact: true,
            });
            let severity = match exposure {
                Exposure::None | Exposure::Guarded => continue,
                Exposure::Inside => Severity::Low,
                Exposure::Open => Severity::Medium,
            };
            let kind = FindingKind::StatusOpen;
            report.add(finding(severity, kind, option, setting.place));
        }
    }
}

fn webdav(config: &Config<'_>, guard: &Guard<'_, '_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Webdav) {
        return;
    }
    let option = Opt::WebdavActivate;
    let contexts = core::iter::once(GLOBAL).chain(config.conditions().map(|(id, _)| id));
    for context in contexts {
        let own = config
            .own(option, context)
            .or(config.own(Opt::WebdavReadonly, context));
        let Some(own) = own else {
            continue;
        };
        if config.is_on(option, context, false) == Some(false) {
            continue;
        }
        let share = service(config, Module::Webdav, context);
        let exposure = guard.exposure(&share);
        if config.is_on(Opt::WebdavReadonly, context, false) == Some(true) {
            if let (Some(severity), true) =
                (exposure.severity(Severity::Low), exposure != Exposure::Guarded)
            {
                let kind = FindingKind::WebdavReadable;
                report.add(finding(severity, kind, own.option, own.place));
            }
            continue;
        }
        if let Some(severity) = exposure.severity(Severity::High) {
            let kind = FindingKind::WebdavWritable;
            report.add(finding(severity, kind, own.option, own.place));
        }

        // Whoever can write files here can have them run.
        let runner = [
            (Module::Cgi, Opt::CgiAssign),
            (Module::Fastcgi, Opt::FastcgiServer),
            (Module::Scgi, Opt::ScgiServer),
            (Module::Ssi, Opt::SsiExtension),
        ]
        .into_iter()
        .filter(|(module, _)| config.may_be_loaded(*module))
        .filter_map(|(_, option)| runner(config, guard, option, &share))
        // The first one that is certain, or else the first one.
        .reduce(|best, next| if next.is_certain && !best.is_certain { next } else { best });
        if let Some(runner) = runner {
            let severity = match (exposure, runner.is_certain) {
                (Exposure::None, _) => continue,
                (Exposure::Open, true) => Severity::High,
                (Exposure::Open, false) | (Exposure::Guarded | Exposure::Inside, true) => {
                    Severity::Medium
                }
                (Exposure::Guarded | Exposure::Inside, false) => Severity::Low,
            };
            let kind = FindingKind::UploadRuns;
            let place = Some(runner.place);
            report.add(finding(severity, kind, own.option, own.place).related(place));
        }
    }
}

/// A list that has files run by their names.
#[derive(Clone, Copy)]
struct Runner {
    /// It surely counts for the whole share.
    is_certain: bool,
    place: Place,
}

/// Searches a list of programs that counts for files in a WebDAV share.
///
/// Writing a file and running it are two requests. They have the path in common, but the
/// method, the scheme or the client can differ. The host name and the socket can differ,
/// too, unless the share has a directory of its own.
fn runner(
    config: &Config<'_>,
    guard: &Guard<'_, '_>,
    option: Opt,
    share: &Service<'_>,
) -> Option<Runner> {
    let mut result: Option<Runner> = None;
    let root = own_root(config, guard, share.context);
    // `mod_cgi` compares the end of a file name, so `/run.cgi` can be an uploaded file.
    // For the others, this is the start of a URL, whatever the name of the file.
    let is_path = |key: Str<'_>| {
        if option == Opt::CgiAssign {
            key.raw().ends_with(b"/")
        } else {
            key.raw().starts_with(b"/")
        }
    };
    // The last condition that is met decides.
    for holder in config.holders(option) {
        if guard.has_other_paths(holder, share)
            || root.is_some_and(|root| guard.is_other_site(holder, root))
        {
            continue;
        }
        let is_certain = guard.covers(holder, share);
        let program = config
            .entries(option, holder)
            .find(|(entry, _)| !entry.key().is_some_and(is_path));
        if let Some((_, place)) = program {
            if is_certain || result.is_none() {
                result = Some(Runner { is_certain, place });
            }
        } else if is_certain {
            // Programs from before are switched off, if this holds for both requests.
            let is_off = config.is_readable(option, holder)
                && config.chain(holder).all(|(id, outer)| {
                    outer.is_about_path()
                        || outer.is_always_met()
                        // Requests that do not meet it have another directory.
                        || root.is_some_and(|root| config.chain(root).any(|(own, _)| own == id))
                });
            result = result.filter(|_| !is_off).map(|runner| Runner {
                is_certain: false,
                ..runner
            });
        }
    }
    result
}

/// The condition that gives a share a `server.document-root` which no other host name or
/// socket serves. `None` if there is none, or in doubt.
fn own_root(config: &Config<'_>, guard: &Guard<'_, '_>, share: u8) -> Option<u8> {
    // These take files from other directories.
    let has_other_ways = [
        Module::Alias,
        Module::Evhost,
        Module::SimpleVhost,
        Module::Userdir,
        Module::Vhostdb,
    ]
    .into_iter()
    .any(|module| config.may_be_loaded(module) && config.module_use(module).is_some());
    if has_other_ways || config.is_incomplete {
        return None;
    }

    let option = Opt::DocumentRoot;
    let mut parts = config.parts(option, share);
    let own = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let directory = plain_directory(own.value)?;
    let is_alone = config
        .settings_of(option)
        .filter(|other| other.context != own.context)
        .all(|other| {
            (other.context == GLOBAL || guard.is_other_site(other.context, own.context))
                && plain_directory(other.value).is_some_and(|other| {
                    !is_below(other, directory) && !is_below(directory, other)
                })
        });
    is_alone.then_some(own.context)
}

/// A full path without variables and `..`.
fn plain_directory(value: Value<'_>) -> Option<&[u8]> {
    value
        .text()
        .map(Str::raw)
        .filter(|path| path.starts_with(b"/") && !leaves_upwards(path))
}

fn listings(config: &Config<'_>, guard: &Guard<'_, '_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Dirlisting) {
        return;
    }
    for option in [Opt::DirListing, Opt::DirListingOld] {
        for setting in config.settings_of(option) {
            if setting.value.flag() != Some(true) {
                continue;
            }
            // Always, or for everything on a socket or with a scheme.
            let is_everywhere = config
                .chain(setting.context)
                .all(|(_, outer)| outer.is_for_everything());
            let base = if is_everywhere {
                Severity::Medium
            } else {
                Severity::Low
            };
            let service = service(config, Module::Dirlisting, setting.context);
            if let Some(severity) = guard.exposure(&service).severity(base) {
                let kind = FindingKind::DirectoryListing;
                report.add(finding(severity, kind, option, setting.place));
            }
        }
    }
}

fn cgi(config: &Config<'_>, guard: &Guard<'_, '_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Cgi) {
        return;
    }
    let option = Opt::CgiAssign;
    for setting in config.settings_of(option) {
        let mut programs = None;
        for entry in setting.value.entries() {
            let place = Place {
                line: entry.line(),
                ..setting.place
            };
            if entry.key().is_some_and(Str::is_blank) {
                let service = service(config, Module::Cgi, setting.context);
                // In a directory of its own, this is the usual way.
                let base = if service.start.is_empty() {
                    Severity::High
                } else {
                    Severity::Low
                };
                if let Some(severity) = guard.exposure(&service).severity(base) {
                    let kind = FindingKind::CgiEverything;
                    report.add(finding(severity, kind, option, place));
                }
            } else {
                programs = programs.or(Some(place));
            }
            if entry.value.text().is_some_and(is_replaceable_program) {
                let kind = FindingKind::ProgramReplaceable;
                report.add(finding(Severity::High, kind, option, place));
            }
        }
        if let Some(place) = programs {
            report.add(finding(
                Severity::Info,
                FindingKind::CgiPrograms,
                option,
                place,
            ));
        }
    }
    for setting in config.settings_of(Opt::CgiSendfile) {
        let has_limit = config
            .entries(Opt::CgiSendfileRoots, setting.context)
            .next()
            .is_some();
        if setting.value.flag() == Some(true) && !has_limit {
            report.add(finding(
                Severity::Low,
                FindingKind::SendfileWide,
                Opt::CgiSendfile,
                setting.place,
            ));
        }
    }
}

/// The backends of an entry such as `".php" => (("socket" => "…"), ("host" => "…"))`.
fn hosts(servers: Value<'_>) -> impl Iterator<Item = Value<'_>> {
    // One list without another one around it is accepted, too.
    let is_single = servers.get("host").is_some()
        || servers.get("socket").is_some()
        || servers.get("port").is_some()
        || servers.get("bin-path").is_some();
    let single = is_single.then_some(servers);
    let nested = servers
        .entries()
        .map(|entry| entry.value)
        .filter(move |value| !is_single && value.is_list());
    single.into_iter().chain(nested)
}

/// Whether a backend also gets requests for files that do not exist.
pub(crate) fn skips_local_check(config: &Config<'_>, option: Opt) -> bool {
    config.settings_of(option).any(|setting| {
        setting.value.entries().any(|entry| {
            hosts(entry.value)
                .any(|host| host.get("check-local").and_then(Value::flag) == Some(false))
        })
    })
}

fn backends(config: &Config<'_>, policy: &Policy<'_>, option: Opt, report: &mut dyn Report) {
    for setting in config.settings_of(option) {
        for entry in setting.value.entries() {
            for host in hosts(entry.value) {
                let place = Place {
                    line: host.line(),
                    ..setting.place
                };
                let mut add =
                    |severity, kind| report.add(finding(severity, kind, option, place));
                let text = |key: &str| host.get(key).and_then(Value::text);
                let is_on = |key: &str| host.get(key).and_then(Value::flag);

                let address = text("host");
                let socket = text("socket")
                    .or(address.filter(|address| address.raw().starts_with(b"/")));
                if socket.is_some_and(|path| is_writable_by_all(path.raw())) {
                    add(Severity::Medium, FindingKind::BackendSocketReplaceable);
                }
                let program = text("bin-path");
                if program.is_some_and(is_replaceable_program) {
                    add(Severity::High, FindingKind::ProgramReplaceable);
                }
                if let (Some(address), None) = (address, socket) {
                    if program.is_some_and(|program| !program.is_blank()) {
                        match started_reach(address, policy) {
                            Reach::Local => {}
                            Reach::Inside => add(Severity::Medium, FindingKind::BackendOpen),
                            Reach::Unknown | Reach::Outside => {
                                add(Severity::High, FindingKind::BackendOpen);
                            }
                        }
                    } else if !is_this_machine(address) {
                        add(Severity::Medium, FindingKind::BackendRemote);
                    }
                }
                let is_path = entry.key().is_some_and(|key| key.raw().starts_with(b"/"));
                if option != Opt::ProxyServer
                    && !is_path
                    && is_on("check-local") == Some(false)
                {
                    add(Severity::Medium, FindingKind::CheckLocalOff);
                }
                let sends_files = is_on("x-sendfile") == Some(true)
                    || is_on("allow-x-send-file") == Some(true);
                if sends_files && host.get("x-sendfile-docroot").is_none() {
                    add(Severity::Low, FindingKind::SendfileWide);
                }
            }
        }
    }
}

/// Who reaches a backend that lighttpd starts itself.
fn started_reach(address: Str<'_>, policy: &Policy<'_>) -> Reach {
    if address.is_blank() || address.is_ignoring_case("localhost") {
        return Reach::Local;
    }
    address.address().map_or(Reach::Unknown, |address| {
        policy.reach_without_firewall(address)
    })
}

fn is_this_machine(address: Str<'_>) -> bool {
    address.is_blank()
        || address.is_ignoring_case("localhost")
        || address
            .address()
            .is_some_and(|address| address.is_loopback() || address.is_unspecified())
}

fn includes(config: &Config<'_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Ssi) {
        return;
    }
    for setting in config.settings_of(Opt::SsiExtension) {
        let has_entries = setting.value.entries().next().is_some();
        if has_entries && config.is_on(Opt::SsiExec, setting.context, true) != Some(false) {
            report.add(finding(
                Severity::Low,
                FindingKind::SsiPrograms,
                Opt::SsiExtension,
                setting.place,
            ));
        }
    }
}

fn home_directories(config: &Config<'_>, guard: &Guard<'_, '_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Userdir) {
        return;
    }
    for setting in config.settings_of(Opt::UserdirPath) {
        if config.is_on(Opt::UserdirActive, setting.context, true) == Some(false) {
            continue;
        }
        let service = Service {
            module: Module::Userdir,
            context: setting.context,
            start: b"/~",
            is_exact: false,
        };
        // A blank path means the whole home directory.
        let base = if setting.value.text().is_some_and(Str::is_blank) {
            Severity::High
        } else {
            Severity::Medium
        };
        if let Some(severity) = guard.exposure(&service).severity(base) {
            let kind = FindingKind::UserDirectories;
            report.add(finding(severity, kind, Opt::UserdirPath, setting.place));
        }
    }
}

/// Parts of a path, without empty ones and `.`.
fn components(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
        .filter(|part| !matches!(*part, b"" | b"."))
}

/// Whether `path` is `directory` or lies below it.
fn is_below(path: &[u8], directory: &[u8]) -> bool {
    let mut parts = components(path);
    path.starts_with(b"/")
        && directory.starts_with(b"/")
        && components(directory).all(|part| parts.next() == Some(part))
}

fn leaves_upwards(path: &[u8]) -> bool {
    components(path).any(|part| part == b"..")
}

fn is_writable_by_all(path: &[u8]) -> bool {
    [&b"/tmp"[..], b"/var/tmp", b"/dev/shm"]
        .into_iter()
        .any(|directory| is_below(path, directory))
}

/// Judges the first word of a command.
fn is_replaceable_program(command: Str<'_>) -> bool {
    let program = command
        .raw()
        .split(|byte| matches!(byte, b' ' | b'\t'))
        .find(|word| !word.is_empty())
        .unwrap_or_default();
    is_writable_by_all(program) || leaves_upwards(program)
}

/// How much of the system a served directory reveals.
fn breadth(path: &[u8]) -> Option<Severity> {
    const SECRET: [&[u8]; 5] = [b"/etc", b"/root", b"/proc", b"/sys", b"/dev"];
    const SYSTEM: [&[u8]; 9] = [
        b"/bin", b"/boot", b"/home", b"/lib", b"/opt", b"/run", b"/sbin", b"/usr", b"/var",
    ];
    // Something below `/dev/shm` is writable by all, which has its own finding.
    let is_whole = path.starts_with(b"/") && components(path).next().is_none();
    if is_whole
        || SECRET
            .into_iter()
            .any(|directory| is_below(path, directory) && !is_writable_by_all(path))
    {
        Some(Severity::High)
    } else if leaves_upwards(path)
        || SYSTEM
            .into_iter()
            .any(|directory| is_below(path, directory) && is_below(directory, path))
    {
        Some(Severity::Medium)
    } else {
        None
    }
}

/// Judges one directory that is served.
fn served(option: Opt, path: Str<'_>, place: Place, report: &mut dyn Report) {
    if let Some(severity) = breadth(path.raw()) {
        report.add(finding(severity, FindingKind::RootBroad, option, place));
    }
    if is_writable_by_all(path.raw()) {
        report.add(finding(
            Severity::Medium,
            FindingKind::RootWritable,
            option,
            place,
        ));
    }
}

/// Judges directories that are served.
fn roots(config: &Config<'_>, policy: &Policy<'_>, report: &mut dyn Report) {
    for setting in config.settings_of(Opt::DocumentRoot) {
        if let Some(path) = setting.value.text() {
            served(Opt::DocumentRoot, path, setting.place, report);
        }
    }
    if !config.may_be_loaded(Module::Alias) {
        return;
    }
    let option = Opt::AliasUrl;
    for setting in config.settings_of(option) {
        for entry in setting.value.entries() {
            let place = Place {
                line: entry.line(),
                ..setting.place
            };
            let Some(path) = entry.value.text() else {
                continue;
            };
            served(option, path, place, report);
            let is_open = entry.key().is_some_and(|key| !key.raw().ends_with(b"/"))
                && path.raw().ends_with(b"/");
            if is_open && policy.may_be_before(50) {
                let kind = FindingKind::AliasSlash;
                report.add(finding(Severity::High, kind, option, place));
            }
        }
    }
}

/// Finds files with secrets below a directory that is served.
fn served_secrets(config: &Config<'_>, report: &mut dyn Report) {
    const FILES: [(Opt, Severity); 8] = [
        (Opt::SslPemfile, Severity::High),
        (Opt::SslPrivkey, Severity::High),
        (Opt::PlainUsers, Severity::High),
        (Opt::HtdigestUsers, Severity::High),
        (Opt::HtpasswdUsers, Severity::High),
        (Opt::WebdavDatabase, Severity::High),
        (Opt::Errorlog, Severity::Medium),
        (Opt::AccesslogFile, Severity::Medium),
    ];
    for (option, severity) in FILES {
        for setting in config.settings_of(option) {
            let Some(file) = setting.value.text() else {
                continue;
            };
            let root = config.settings_of(Opt::DocumentRoot).find(|root| {
                root.value
                    .text()
                    .is_some_and(|directory| is_below(file.raw(), directory.raw()))
            });
            let alias = config
                .settings_of(Opt::AliasUrl)
                .filter(|_| config.may_be_loaded(Module::Alias))
                .find(|alias| {
                    alias.value.entries().any(|entry| {
                        entry
                            .value
                            .text()
                            .is_some_and(|directory| is_below(file.raw(), directory.raw()))
                    })
                });
            if let Some(directory) = root.or(alias) {
                let finding = finding(severity, FindingKind::SecretServed, option, setting.place);
                report.add(finding.related(Some(directory.place)));
            }
        }
    }
}

fn links(config: &Config<'_>, report: &mut dyn Report) {
    let option = Opt::Symlinks;
    let on = config
        .settings_of(option)
        .find(|setting| setting.value.flag() != Some(false));
    let is_default = config.own(option, GLOBAL).is_none();
    if is_default || on.is_some() {
        let mut finding = Finding::new(Severity::Info, FindingKind::FollowSymlink);
        finding.place = on.map(|setting| setting.place);
        report.add(finding.option(option.name()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(is_below(b"/srv/www/a", b"/srv/www/"));
        assert!(is_below(b"/srv//www/./a", b"/srv/www"));
        assert!(is_below(b"/srv/www", b"/srv/www") && is_below(b"/a", b"/"));
        assert!(!is_below(b"/srv/www2", b"/srv/www") && !is_below(b"/srv", b"/srv/www"));
        assert!(!is_below(b"srv/www", b"/srv"));
        assert!(leaves_upwards(b"/a/../b") && !leaves_upwards(b"/a/..b"));
    }

    #[test]
    fn directories() {
        for (path, severity) in [
            ("/", Some(Severity::High)),
            ("//./", Some(Severity::High)),
            ("/etc/lighttpd", Some(Severity::High)),
            ("/var", Some(Severity::Medium)),
            ("/var/www", None),
            ("/srv/../etc", Some(Severity::Medium)),
            ("/dev/shm/a", None),
            ("www", None),
        ] {
            assert_eq!(breadth(path.as_bytes()), severity, "{path}");
        }
    }

    #[test]
    fn programs() {
        for (command, is_replaceable) in [
            ("/tmp/a", true),
            ("/usr/bin/php-cgi -c /tmp/php.ini", false),
            ("/usr/bin/../../tmp/a", true),
            ("", false),
        ] {
            let command_text = Str::new(command.as_bytes());
            assert_eq!(is_replaceable_program(command_text), is_replaceable, "{command}");
        }
    }
}
