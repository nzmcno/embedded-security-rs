//! Commands: what they start, and from where.

mod common;

use common::{check, check_as};

const PROGRAM: &[&str] = &["high PROGRAM-WRITABLE"];
const SCRIPT: &[&str] = &["high SCRIPT-WRITABLE"];
const UNCLEAR: &[&str] = &["medium UNCLEAR"];

#[test]
fn programs_in_writable_places() {
    for command in [
        "/tmp/a",
        "/tmp/a b c",
        "'/tm'p/a",
        "/tm\\p/a",
        "/opt/../tmp/a",
        "/var/tmp/a",
        "/dev/shm/a",
        "/home/bob/a",
        "/media/x/a",
        "/mnt/usb/a",
        "/mnt/sda1/a",
        "~bob/a",
        "/tmp/$X",
        "true; /tmp/a",
        "false || /tmp/a",
        "true && /tmp/a",
        "true | /tmp/a",
        "true & /tmp/a",
        "(true; /tmp/a)",
        "{ /tmp/a; }",
        "[ -x /tmp/a ] && /tmp/a",
        "if test -x /tmp/a; then /tmp/a; fi",
        "for x in 1 2; do /tmp/a; done",
        "case x in x) /tmp/a;; esac",
        "echo $(/tmp/a)",
        "echo \"b $(/tmp/a) c\"",
        "echo `/tmp/a`",
        "diff <(/tmp/a) /etc/b",
        "cd /tmp && ./a",
        "cd /tmp; ./a",
        "(cd /tmp; ./a)",
        "cd /tmp; (cd /opt); ./a",
        "cd /opt || cd /tmp; ./a",
        "cd / && tmp/a",
        "cd /tmp/b && ../a",
        "sh -c '/tmp/a'",
        "bash -lc 'cd /opt && /tmp/a'",
        "bash -o pipefail -c /tmp/a",
        "sh -c \"sh -c '/tmp/a'\"",
        "su -c /tmp/a",
        "su - root -c '/tmp/a b'",
        "su root --command=/tmp/a",
        "flock -n /run/x -c '/tmp/a'",
        "trap '/tmp/a' EXIT",
        "eval '/tmp/a'",
        "exec /tmp/a",
        "find /srv -type f -exec /tmp/a {} +",
        "find /srv -exec true {} \\; -exec /tmp/a {} \\;",
        "echo $((1 + $(/tmp/a)))",
        "echo $((/tmp/a); (true))",
        "(case x in x) true;; y) true;; esac; /tmp/a)",
        "~root/../tmp/a",
    ] {
        check(command, PROGRAM);
    }
}

#[test]
fn programs_behind_wrappers() {
    for wrapper in [
        "nice -n 10",
        "nice -10",
        "nice",
        "/usr/bin/nice --adjustment=5",
        "ionice -c 3",
        "ionice -c2 -n7 nice",
        "nohup",
        "setsid -f",
        "A=b",
        "env A=b",
        "env -i",
        "env - A=b",
        "env -u X",
        "timeout 60",
        "timeout -k 5 --signal TERM 60",
        "stdbuf -oL",
        "chrt -i 0",
        "taskset -c 1",
        "taskset 0x3",
        "flock -n /run/x",
        "flock -w 5 /run/x",
        "time -p",
        "command",
        "sudo",
        "sudo -n -u root",
        "doas",
        "su-exec root",
        "runuser -u root --",
        "s6-setuidgid root",
        "chpst -u root",
        "setpriv --nnp",
        "chroot /srv",
        "chronic",
        "cronic",
        "run-one",
        "busybox",
        "systemd-cat -t x",
        "true | xargs -n 1 -P4",
        "!",
        "if",
    ] {
        check(&format!("{wrapper} /tmp/a"), PROGRAM);
    }
}

#[test]
fn scripts_in_writable_places() {
    for command in [
        "sh /tmp/a",
        "sh -e /tmp/a b",
        "bash --norc /tmp/a",
        "bash --rcfile /tmp/a -i",
        "sh < /tmp/a",
        "sh -s < /tmp/a",
        ". /tmp/a",
        "source /tmp/a && b",
        "cd /tmp; sh a",
        "su root /tmp/a",
        "python3 -u /tmp/a.py",
        "python3 -W ignore /tmp/a.py",
        "python3 < /tmp/a.py",
        "perl -I /opt/b /tmp/a",
        "node -r /tmp/a /opt/b",
        "awk -f /tmp/a /etc/b",
        "php -f /tmp/a.php",
        "run-parts /tmp/a",
        "run-parts --report -u 022 /tmp/a",
        "logrotate /tmp/a.conf",
        "make -C /home/bob/a",
    ] {
        check(command, SCRIPT);
    }
}

#[test]
fn usual_commands() {
    for command in [
        "/usr/bin/a b",
        "a b",
        "sh /opt/a",
        "~/a",
        "$HOME/a",
        "cd && ./a",
        "cd /opt && ./a",
        "cd /tmp; cd /opt; ./a",
        "/mnt/data/a",
        "/tmpfiles/a",
        "a 2>&1 | logger -t b",
        "a # /tmp/a",
        "test -x /tmp/a",
        "command -v a > /dev/null && a",
        "sudo -l",
        "find /srv -name '*.x' -delete",
        "echo '$(/tmp/a)'",
        "echo $((1 + 2))",
        "a --url=https://a.example/tmp/b",
        "sed -i 's/x/y/' /etc/b",
        "python3 /opt/a.py",
        "python3 -m a",
        "sh",
        "su bob",
        "timeout 60",
        "date +\\%F",
    ] {
        check(command, &[]);
    }
}

#[test]
fn other_accounts() {
    check_as("bob", "/tmp/a", &["medium PROGRAM-WRITABLE"]);
    check_as("bob", "/home/eve/a", &["medium PROGRAM-WRITABLE"]);
    check_as("bob", "/home/bob/a", &[]);
    check_as("bob", "/home/$USER/a", &["low UNCLEAR"]);
    check_as("bob", "~bob/a", &[]);
    check_as("bob", "sudo /home/bob/a", &["high PROGRAM-WRITABLE"]);
    check_as("bob", "$X", &["low UNCLEAR"]);
    check_as("", "/home/bob/a", PROGRAM);
    check("su bob -c /tmp/a", &["medium PROGRAM-WRITABLE"]);
    check("su -c /home/bob/a - bob", &[]);
    check("su -s /tmp/sh -c a bob", &["medium PROGRAM-WRITABLE"]);
    check("su bob /tmp/a", &["medium SCRIPT-WRITABLE"]);
    check("sudo -u bob /home/bob/a", &[]);
    check("sudo -ubob nice /home/bob/a", &[]);
    check("chpst -u bob:staff /home/bob/a", &[]);
    check("runuser -u bob -- /home/bob/a", &[]);
    check("sudo -u $X /home/bob/a", PROGRAM);
}

#[test]
fn unclear_commands() {
    for command in [
        "$X",
        "$X/a",
        "/opt/$X/a",
        "/opt/*/a",
        "sh $X",
        ". $X/a",
        "cd $X && ./a",
        "cd - && ./a",
        "nice --new /opt/a",
        "su --new bob",
        "script -c /opt/a",
        "systemd-run /opt/a",
        "echo a | sh",
        "echo a | python3 -",
        "sh <<< a",
        "eval a b",
        "$(a)",
        "a $'b'",
        "sh -c 'a",
        "for x in /opt/*; do $x; done",
        "find /srv -exec sh {} \\;",
        "xargs -I{} sh {}",
        "{/tmp/a,b}",
        "echo `echo \\`/tmp/a\\``",
    ] {
        check(command, UNCLEAR);
    }
    check("cat /tmp/a | sh", &["high UNCLEAR", "info ARGUMENT-WRITABLE"]);
    check("script -c /tmp/a", &["high UNCLEAR"]);
    // Text in other languages is not read.
    check("perl -e 'sleep 5' && a", &["low UNCLEAR"]);
    check("python3 -c 'open(\"/tmp/a\")'", UNCLEAR);
    check("$(/tmp/a)", &["high PROGRAM-WRITABLE", "medium UNCLEAR"]);
    check(
        "find /tmp -exec sh {} \\;",
        &["high SCRIPT-WRITABLE", "info ARGUMENT-WRITABLE"],
    );
}

#[test]
fn downloads() {
    for command in [
        "curl https://a.example/x | sh",
        "wget -qO- https://a.example/x | bash -s b",
        "curl https://a.example/x | gunzip | sudo sh",
        "sh -c \"$(curl -fsSL https://a.example/x)\"",
        "bash <(curl https://a.example/x)",
        "eval \"$(curl https://a.example/x)\"",
        "curl https://a.example/x | python3",
        "wget -O /opt/x https://a.example/y && sh /opt/x",
        "curl https://a.example/y > /opt/x; /opt/x",
        "wget https://a.example/x.sh; chmod +x x.sh; ./x.sh",
    ] {
        check(command, &["medium DOWNLOAD-RUN"]);
    }
    let clear = &["low DOWNLOAD-CLEAR", "high DOWNLOAD-RUN-OPEN"];
    check("curl http://a.example/x | sh", clear);
    check("curl a.example/x | sh", clear);
    check("wget http://a.example/x.sh && . ./x.sh", clear);
    check("curl $X | sh", &["high DOWNLOAD-RUN-OPEN"]);
    let unchecked = &["medium CHECK-OFF", "high DOWNLOAD-RUN-OPEN"];
    check("curl -k https://a.example/x | sh", unchecked);
    check("wget --no-check-certificate -O- https://a.example/x | sh", unchecked);
    check_as("bob", "curl https://a.example/x | sh", &["low DOWNLOAD-RUN"]);

    check("curl https://a.example/x", &[]);
    check("wget -q -O - http://localhost/x", &[]);
    check("wget http://a.example/x", &["low DOWNLOAD-CLEAR"]);
    check("wget -O /tmp/x https://a.example/x", &["medium OUTPUT-WRITABLE"]);
    check("cd /tmp && wget https://a.example/x", &["medium OUTPUT-WRITABLE"]);
}

#[test]
fn wildcards() {
    check("cd /home && tar czf /srv/a.tgz *", &["high WILDCARD"]);
    check("cd /srv/b; tar czf /srv/a.tgz *", &["medium WILDCARD"]);
    check("cd /srv/b; chown bob [a-z]*", &["medium WILDCARD"]);
    check("rm -f *.b", &["low WILDCARD"]);
    check("cd /tmp && a *", &["medium WILDCARD"]);
    check("tar czf /srv/a.tgz -- *", &[]);
    check("tar czf /srv/a.tgz ./* /opt/*", &[]);
    check("tar czf /srv/a.tgz '*'", &[]);
}

#[test]
fn outputs_and_arguments() {
    check("a > /tmp/b", &["medium OUTPUT-WRITABLE"]);
    check("a >> /home/bob/b", &["medium OUTPUT-WRITABLE"]);
    check("a 2> /tmp/b", &["medium OUTPUT-WRITABLE"]);
    check("a | tee -a /tmp/b", &["medium OUTPUT-WRITABLE"]);
    check("cd /tmp && a > b", &["medium OUTPUT-WRITABLE"]);
    check("a > /var/log/b", &[]);
    check("a > /dev/null", &[]);
    for command in ["a > /dev/null 2>&1", "a 2>/dev/null", "a &>/dev/null", "a >&/dev/null"] {
        check(command, &["info OUTPUT-OFF"]);
    }
    check("a --config=/tmp/b", &["low ARGUMENT-WRITABLE"]);
    check("a -c/tmp/b", &["low ARGUMENT-WRITABLE"]);
    check("cp /tmp/b /opt/b", &["low ARGUMENT-WRITABLE"]);
    check("rm -rf /tmp/b", &["info ARGUMENT-WRITABLE"]);
    check("find /tmp -mtime 7 -delete", &["info ARGUMENT-WRITABLE"]);
}

#[test]
fn other_dangers() {
    check("nc a.example 80", &["medium NETWORK-TOOL"]);
    check("socat EXEC:/opt/a -", &["high NETWORK-TOOL"]);
    check("a > /dev/tcp/a.example/80", &["high NETWORK-TOOL"]);
    check("chmod -R 777 /opt/a", &["medium RIGHTS-OPEN"]);
    check("chmod u+s /opt/a", &["medium RIGHTS-OPEN"]);
    check("chmod 1777 /opt/a", &[]);
    check("a --password abcd", &["medium SECRET"]);
    check("curl https://a:bcd@a.example/x", &["medium SECRET"]);
    check("ssh -o StrictHostKeyChecking=no a.example b", &["medium CHECK-OFF"]);
    check("GIT_SSL_NO_VERIFY=1 git pull", &["medium CHECK-OFF"]);
    check("PATH=/tmp:/bin a", &["high PATH-OPEN"]);
    check("PATH=$PATH:/opt/bin a", &[]);
    check("LD_PRELOAD=/tmp/a b", &["high ENV-WRITABLE LD_PRELOAD"]);
    check(
        "export PATH=.:/bin; cd /tmp; a",
        &["medium PATH-RELATIVE", "high PROGRAM-WRITABLE"],
    );
}

#[test]
fn input_from_the_line() {
    check("mail -s a root%b", &["medium PERCENT"]);
    check("sh%/tmp/a", &["medium PERCENT", "medium UNCLEAR"]);
    check("echo \\%; /tmp/a", PROGRAM);
    // Behind the sign it is no command.
    check("echo %; /tmp/a", &["medium PERCENT"]);
}

#[test]
fn limits() {
    // 128 commands are read.
    let mut line = "a;".repeat(127);
    check(&(line.clone() + "/tmp/a"), PROGRAM);
    line += "a;";
    check(&(line + "/tmp/a"), UNCLEAR);
    // 48 words.
    let line = "a ".repeat(48);
    check(&line, &[]);
    check(&(line + "b"), UNCLEAR);
    check(&"$(".repeat(20), UNCLEAR);
    // 8 texts wait at the same time. Here 5 are left when 6 more come.
    let first = "$(a) ".repeat(5);
    let more = "$(a) ".repeat(6);
    check(&format!("a {first}$(a $(a) $(a))"), &[]);
    check(&format!("a {first}$(a {more})"), UNCLEAR);
}
