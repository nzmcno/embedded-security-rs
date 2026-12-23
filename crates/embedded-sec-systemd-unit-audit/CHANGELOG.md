# Changelog

## 0.1.0 — unreleased

- Initial experimental source: service and socket units with drop-in files by the manual pages of systemd 263, commands followed through prefixes, wrappers, BusyBox applets and `sh -c`, addresses of sockets, state of 30 protections, text that looks like a secret, findings without text of the files, fuzz target. The rules for commands were taken from `embedded-sec-init-service-audit`. After an independent static review: unusual line ends and broken sections can no longer hide a command or show a protection as "on", `SUA-EXCEPTION`, `IPCNamespacePath`, `ImportCredential`. Not compiled, tests not run, hardware compatibility unverified.
