"""A fake POSIX-ish shell. Pure logic: nothing here touches the real OS, network or filesystem.

Every input line is recorded; outputs are canned and just plausible enough to keep bots talking.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

MAX_LINE = 4096

# Split a command line into individual commands on ; && || | and newlines (outside quotes).
_SPLIT_RE = re.compile(r"""((?:[^;&|'"\n]|'[^']*'|"(?:\\.|[^"\\])*")+)""")
URL_RE = re.compile(r"""(?:https?|ftp|tftp)://[^\s'";|&<>]+""", re.IGNORECASE)

ETC_USERS_FILE = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:deploy,,,:/home/deploy:/bin/bash
"""

CPUINFO = """processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
cpu MHz\t\t: 2399.998
cache size\t: 35840 KB
cpu cores\t: 2
"""

FS: dict[str, list[str]] = {
    "/": [
        "bin",
        "boot",
        "dev",
        "etc",
        "home",
        "lib",
        "opt",
        "proc",
        "root",
        "srv",
        "tmp",
        "usr",
        "var",
    ],
    "/root": [".bash_history", ".bashrc", ".ssh", "backup.tar.gz", "notes.txt"],
    "/home": ["deploy"],
    "/home/deploy": [".bashrc", "app", "deploy.sh"],
    "/tmp": [],  # nosec B108 - fake listing
    "/etc": ["hostname", "hosts", "passwd", "shadow", "ssh", "crontab", "os-release"],
    "/var": ["log", "www", "backups"],
    "/var/www": ["html"],
}

FILES: dict[str, str] = {
    "/etc/passwd": ETC_USERS_FILE,
    "/proc/cpuinfo": CPUINFO,
    "/etc/os-release": 'NAME="Ubuntu"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\n',
    "/root/notes.txt": "TODO: rotate db password before migration\n",
    "/etc/hosts": "127.0.0.1 localhost\n10.0.12.4 db-primary\n10.0.12.5 db-replica\n",
}


def split_commands(line: str) -> list[str]:
    """``"cd /tmp; wget x && sh y | tee z"`` -> ``["cd /tmp", "wget x", "sh y", "tee z"]``."""
    return [c.strip() for c in _SPLIT_RE.findall(line[:MAX_LINE]) if c.strip()]


def extract_urls(line: str) -> list[str]:
    return URL_RE.findall(line)[:10]


@dataclass
class FakeShell:
    hostname: str = "srv-prod-01"
    username: str = "root"
    cwd: str = "/root"
    history: list[str] = field(default_factory=list)
    exited: bool = False

    @property
    def prompt(self) -> str:
        sigil = "#" if self.username == "root" else "$"
        home = "/root" if self.username == "root" else f"/home/{self.username}"
        path = "~" if self.cwd == home else self.cwd
        return f"{self.username}@{self.hostname}:{path}{sigil} "

    def handle(self, line: str) -> str:
        """Run one input line; returns the text to send back (without the next prompt)."""
        line = line[:MAX_LINE]
        if line.strip():
            self.history.append(line)
        out = [self._run(cmd) for cmd in split_commands(line)]
        return "".join(o for o in out if o)

    # ------------------------------------------------------------------ commands
    def _run(self, cmd: str) -> str:
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = cmd.split()
        if not argv:
            return ""
        # Strip env assignments / sudo / busybox prefixes bots like to use.
        while argv and ("=" in argv[0] and not argv[0].startswith("=")):
            argv = argv[1:]
        while argv and argv[0] in ("sudo", "busybox", "nohup", "timeout", "exec"):
            argv = argv[1:]
            if argv and argv[0].isdigit():
                argv = argv[1:]
        if not argv:
            return ""
        name, args = argv[0].rsplit("/", 1)[-1], argv[1:]
        handler = getattr(self, f"_cmd_{name.replace('-', '_')}", None)
        if handler is None:
            if name in (
                "chmod",
                "chattr",
                "mkdir",
                "rm",
                "touch",
                "export",
                "kill",
                "pkill",
                "history",
                "unset",
                "crontab",
                "service",
                "systemctl",
                "ulimit",
                "sleep",
                "cp",
                "mv",
                "ln",
                "iptables",
                "sh",
                "bash",
                "./",
                "true",
                "cd..",
                ":",
            ):
                return ""
            return f"-bash: {name}: command not found\n"
        out: str = handler(args)
        return out

    def _cmd_exit(self, args: list[str]) -> str:
        self.exited = True
        return "logout\n"

    _cmd_logout = _cmd_exit

    def _cmd_whoami(self, args: list[str]) -> str:
        return f"{self.username}\n"

    def _cmd_id(self, args: list[str]) -> str:
        if self.username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n"
        return f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username})\n"

    def _cmd_hostname(self, args: list[str]) -> str:
        return f"{self.hostname}\n"

    def _cmd_pwd(self, args: list[str]) -> str:
        return f"{self.cwd}\n"

    def _cmd_uname(self, args: list[str]) -> str:
        if "-a" in args:
            return (
                f"Linux {self.hostname} 5.15.0-105-generic #115-Ubuntu SMP Mon Apr 15 "
                "09:52:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n"
            )
        if "-m" in args:
            return "x86_64\n"
        return "Linux\n"

    def _cmd_nproc(self, args: list[str]) -> str:
        return "2\n"

    def _cmd_uptime(self, args: list[str]) -> str:
        return " 14:02:11 up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n"

    def _cmd_w(self, args: list[str]) -> str:
        return self._cmd_uptime(args)

    def _cmd_free(self, args: list[str]) -> str:
        return (
            "               total        used        free      shared  buff/cache   available\n"
            "Mem:         4026532     1213044      402112        1236     2411376     2541828\n"
            "Swap:              0           0           0\n"
        )

    def _cmd_echo(self, args: list[str]) -> str:
        return " ".join(a for a in args if a not in ("-e", "-n")) + "\n"

    def _cmd_cd(self, args: list[str]) -> str:
        target = args[0] if args else "/root"
        if target == "~":
            target = "/root"
        if not target.startswith("/"):
            target = (
                (self.cwd.rstrip("/") + "/" + target)
                if target != ".."
                else (self.cwd.rsplit("/", 1)[0] or "/")
            )
        if target in FS or target in ("/proc", "/usr", "/opt", "/srv", "/dev", "/var/log"):
            self.cwd = target
            return ""
        return f"-bash: cd: {args[0] if args else target}: No such file or directory\n"

    def _cmd_ls(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")] or [self.cwd]
        entries = FS.get(paths[0])
        if entries is None:
            return f"ls: cannot access '{paths[0]}': No such file or directory\n"
        show_all = any(a.startswith("-") and "a" in a for a in args)
        names = [e for e in entries if show_all or not e.startswith(".")]
        return ("  ".join(names) + "\n") if names else ""

    def _cmd_cat(self, args: list[str]) -> str:
        out = []
        for path in args:
            full = path if path.startswith("/") else f"{self.cwd.rstrip('/')}/{path}"
            if full in FILES:
                out.append(FILES[full])
            elif full == "/etc/shadow":
                out.append(
                    "cat: /etc/shadow: Permission denied\n"
                    if self.username != "root"
                    else "root:$6$Zq1...redacted...:19700:0:99999:7:::\n"
                )
            else:
                out.append(f"cat: {path}: No such file or directory\n")
        return "".join(out)

    def _cmd_ps(self, args: list[str]) -> str:
        return (
            "    PID TTY          TIME CMD\n      1 ?        00:00:03 systemd\n"
            "    812 ?        00:00:00 sshd\n   1204 ?        00:01:12 nginx\n"
            "   2231 pts/0    00:00:00 bash\n   2245 pts/0    00:00:00 ps\n"
        )

    def _cmd_wget(self, args: list[str]) -> str:
        urls = [a for a in args if "://" in a]
        if not urls:
            return "wget: missing URL\n"
        host = urls[0].split("://", 1)[1].split("/", 1)[0][:100]
        return (
            f"--2024-05-01 14:02:11--  {urls[0][:200]}\nResolving {host}... failed: "
            "Temporary failure in name resolution.\n"
        )

    def _cmd_curl(self, args: list[str]) -> str:
        urls = [a for a in args if "://" in a]
        if not urls:
            return "curl: try 'curl --help' for more information\n"
        return "curl: (6) Could not resolve host\n"

    _cmd_tftp = _cmd_curl
    _cmd_ftpget = _cmd_curl

    def _cmd_which(self, args: list[str]) -> str:
        return "".join(f"/usr/bin/{a}\n" for a in args if a.isidentifier())

    def _cmd_passwd(self, args: list[str]) -> str:
        return "passwd: Authentication token manipulation error\npasswd: password unchanged\n"

    def _cmd_lscpu(self, args: list[str]) -> str:
        return "Architecture: x86_64\nCPU(s): 2\nModel name: Intel(R) Xeon(R) CPU E5-2680 v4\n"
