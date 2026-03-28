#!/usr/bin/env python3
# =============================================================================
# SIGNUM — AI-powered signal detection in live Linux artifacts
# =============================================================================
#   signum_collector.py
#   Live Linux forensic artifact collector
#
#   Collects forensic artifacts from a running Linux system and writes them
#   to a structured output directory for later analysis by signum_AI_analyzer.py
#
# Usage:
#   sudo python3 signum_collector.py -o /tmp/case001 [OPTIONS]
#
# Options:
#   -o, --output-dir DIR   Output directory (default: ./SIGNUM_<host>_<ts>)
#   --no-proc              Skip per-PID /proc collection
#   --no-history           Skip shell history collection
#   --suid-scan            Enable SUID/SGID binary enumeration (slow)
#   -h, --help             Show this help message
#
# Requirements:
#   Python 3.8+  |  Run as root for full artifact coverage
# =============================================================================

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# COLOUR OUTPUT
# ─────────────────────────────────────────────────────────────────────────────
RED    = "\033[0;31m"
YELLOW = "\033[1;33m"
GREEN  = "\033[0;32m"
CYAN   = "\033[0;36m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

BANNER = f"""{BOLD}{CYAN}
  ███████╗██╗ ██████╗ ███╗   ██╗██╗   ██╗███╗   ███╗
  ██╔════╝██║██╔════╝ ████╗  ██║██║   ██║████╗ ████║
  ███████╗██║██║  ███╗██╔██╗ ██║██║   ██║██╔████╔██║
  ╚════██║██║██║   ██║██║╚██╗██║██║   ██║██║╚██╔╝██║
  ███████║██║╚██████╔╝██║ ╚████║╚██████╔╝██║ ╚═╝ ██║
  ╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝

  AI-powered signal detection in live Linux artifacts
  [ Collector v1.0.0 ]
{RESET}"""

ERRORS   = []
WARNINGS = []
COLLECTED = []


def log(msg):   print(f"{CYAN}[*]{RESET} {msg}")
def ok(msg):    print(f"{GREEN}[+]{RESET} {msg}"); COLLECTED.append(msg)
def warn(msg):  print(f"{YELLOW}[!]{RESET} {msg}"); WARNINGS.append(msg)
def err(msg):   print(f"{RED}[ERROR]{RESET} {msg}"); ERRORS.append(msg)
def section(title): print(f"\n{BOLD}{CYAN}{'='*60}{RESET}\n{BOLD}  {title}{RESET}\n{BOLD}{CYAN}{'='*60}{RESET}")


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def run_cmd(cmd: str) -> str:
    """Run a shell command, return stdout as string. Never raises."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=30
        )
        return result.stdout.strip()
    except Exception as e:
        return f"[command error: {e}]"


def read_file(path: str) -> str:
    """Read a file safely, return contents or error string."""
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except PermissionError:
        return "[permission denied]"
    except FileNotFoundError:
        return "[not found]"
    except Exception as e:
        return f"[read error: {e}]"


def read_binary_as_text(path: str, max_bytes: int = 65536) -> str:
    """Read a binary file, decode null-separated values (e.g. /proc cmdline)."""
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes)
        return data.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except PermissionError:
        return "[permission denied]"
    except Exception:
        return "[unreadable]"


def write_artifact(out_dir: Path, filename: str, content: str):
    """Write a string artifact to the output directory."""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / filename
        dest.write_text(content, encoding="utf-8", errors="replace")
        ok(f"Saved: {dest.relative_to(out_dir.parent.parent if out_dir.parent.parent.exists() else out_dir.parent)}")
    except Exception as e:
        err(f"Failed to write {filename}: {e}")


def resolve_symlink(path: str) -> str:
    """Resolve a symlink path, return target or error."""
    try:
        return os.readlink(path)
    except PermissionError:
        return "[permission denied]"
    except OSError:
        return "[unresolvable]"


def hex_to_ip(hex_str: str) -> str:
    """Convert a little-endian hex IP (from /proc/net/tcp) to dotted decimal."""
    try:
        addr = int(hex_str, 16)
        return socket.inet_ntoa(struct.pack("<I", addr))
    except Exception:
        return hex_str


def parse_proc_net(path: str) -> str:
    """Parse /proc/net/tcp or /proc/net/udp into readable IP:port lines."""
    try:
        lines = read_file(path).splitlines()
        results = []
        for line in lines[1:]:  # skip header
            parts = line.split()
            if len(parts) < 4:
                continue
            local_hex, remote_hex = parts[1], parts[2]
            state_hex = parts[3]
            local_ip, local_port = local_hex.split(":")
            remote_ip, remote_port = remote_hex.split(":")
            local  = f"{hex_to_ip(local_ip)}:{int(local_port, 16)}"
            remote = f"{hex_to_ip(remote_ip)}:{int(remote_port, 16)}"
            state_map = {
                "01": "ESTABLISHED", "02": "SYN_SENT",  "03": "SYN_RECV",
                "04": "FIN_WAIT1",   "05": "FIN_WAIT2", "06": "TIME_WAIT",
                "07": "CLOSE",       "08": "CLOSE_WAIT", "09": "LAST_ACK",
                "0A": "LISTEN",      "0B": "CLOSING",
            }
            state = state_map.get(state_hex.upper(), state_hex)
            results.append(f"{local:<26} -> {remote:<26} [{state}]")
        return "\n".join(results) if results else "[no entries]"
    except Exception as e:
        return f"[parse error: {e}]"


# ─────────────────────────────────────────────────────────────────────────────
# COLLECTION MODULES
# ─────────────────────────────────────────────────────────────────────────────

def collect_system_info(out: Path):
    section("1/8  System Information")
    d = out / "01_system_info"

    artifacts = {
        "uname.txt":        run_cmd("uname -a"),
        "hostname.txt":     run_cmd("hostname -f 2>/dev/null || hostname"),
        "uptime.txt":       run_cmd("uptime"),
        "date.txt":         run_cmd("date"),
        "os_release.txt":   read_file("/etc/os-release"),
        "cpuinfo.txt":      read_file("/proc/cpuinfo"),
        "meminfo.txt":      read_file("/proc/meminfo"),
        "loadavg.txt":      read_file("/proc/loadavg"),
        "proc_version.txt": read_file("/proc/version"),
        "df.txt":           run_cmd("df -h"),
        "mounts.txt":       read_file("/proc/mounts"),
        "lsblk.txt":        run_cmd("lsblk -o NAME,SIZE,TYPE,MOUNTPOINT 2>/dev/null || echo '[lsblk unavailable]'"),
        "tmp_listing.txt":  run_cmd("ls -laR /tmp 2>/dev/null"),
        "proc_modules.txt": read_file("/proc/modules"),
    }

    for fname, content in artifacts.items():
        write_artifact(d, fname, content)


def collect_users_auth(out: Path):
    section("2/8  Users & Authentication")
    d = out / "02_users_auth"

    artifacts = {
        "passwd.txt":       read_file("/etc/passwd"),
        "shadow.txt":       read_file("/etc/shadow"),
        "group.txt":        read_file("/etc/group"),
        "sudoers.txt":      read_file("/etc/sudoers"),
        "who.txt":          run_cmd("who"),
        "w.txt":            run_cmd("w"),
        "last.txt":         run_cmd("last -F -w 2>/dev/null || last"),
        "lastb.txt":        run_cmd("lastb -F -w 2>/dev/null || echo '[lastb unavailable or empty]'"),
        "id_root.txt":      run_cmd("id root"),
    }

    for fname, content in artifacts.items():
        write_artifact(d, fname, content)

    # sudoers.d directory
    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        for f in sudoers_d.iterdir():
            if f.is_file():
                write_artifact(d / "sudoers.d", f.name, read_file(str(f)))


def collect_processes_network(out: Path):
    section("3/8  Processes & Network")
    d = out / "03_processes_network"

    artifacts = {
        "ps_aux.txt":       run_cmd("ps aux"),
        "ps_tree.txt":      run_cmd("ps auxf"),
        "lsof.txt":         run_cmd("lsof 2>/dev/null || echo '[lsof unavailable]'"),
        "ss.txt":           run_cmd("ss -antp"),
        "netstat.txt":      run_cmd("netstat -antp 2>/dev/null || echo '[netstat unavailable]'"),
        "arp.txt":          run_cmd("arp -n 2>/dev/null || ip neigh"),
        "ip_route.txt":     run_cmd("ip route"),
        "ip_addr.txt":      run_cmd("ip addr"),
        "ifconfig.txt":     run_cmd("ifconfig -a 2>/dev/null || ip link"),
        "iptables.txt":     run_cmd("iptables -L -n -v 2>/dev/null || echo '[iptables unavailable]'"),
        "resolv_conf.txt":  read_file("/etc/resolv.conf"),
        "hosts.txt":        read_file("/etc/hosts"),
        # /proc/net parsed
        "proc_net_tcp.txt":  parse_proc_net("/proc/net/tcp"),
        "proc_net_tcp6.txt": parse_proc_net("/proc/net/tcp6"),
        "proc_net_udp.txt":  parse_proc_net("/proc/net/udp"),
        "proc_net_udp6.txt": parse_proc_net("/proc/net/udp6"),
        "proc_net_arp.txt":  read_file("/proc/net/arp"),
    }

    for fname, content in artifacts.items():
        write_artifact(d, fname, content)


def collect_persistence(out: Path):
    section("4/8  Persistence & Scheduled Tasks")
    d = out / "04_persistence"

    # Crontabs
    cron_sources = [
        ("/etc/crontab",           "crontab_etc.txt"),
        ("/etc/cron.d",            "cron_d"),
        ("/etc/cron.daily",        "cron_daily"),
        ("/etc/cron.hourly",       "cron_hourly"),
        ("/etc/cron.weekly",       "cron_weekly"),
        ("/etc/cron.monthly",      "cron_monthly"),
        ("/var/spool/cron",        "user_crontabs"),
        ("/var/spool/cron/crontabs", "user_crontabs"),
    ]

    for src, dst in cron_sources:
        p = Path(src)
        if p.is_file():
            write_artifact(d, dst, read_file(src))
        elif p.is_dir():
            try:
                for f in p.iterdir():
                    if f.is_file():
                        write_artifact(d / dst, f.name, read_file(str(f)))
            except PermissionError:
                warn(f"Permission denied: {src} (skipped)")

    # Startup / init
    write_artifact(d, "systemctl_list.txt",
                   run_cmd("systemctl list-units --type=service --all 2>/dev/null || echo '[systemctl unavailable]'"))
    write_artifact(d, "rc_local.txt",
                   read_file("/etc/rc.local"))
    write_artifact(d, "lsmod.txt", run_cmd("lsmod"))
    write_artifact(d, "sys_modules.txt", run_cmd("ls /sys/module/ 2>/dev/null"))

    # SSH keys and config
    ssh_dir = d / "ssh"
    write_artifact(ssh_dir, "sshd_config.txt", read_file("/etc/ssh/sshd_config"))
    try:
        ssh_homedirs = list(Path("/home").iterdir()) + [Path("/root")]
    except PermissionError:
        ssh_homedirs = [Path("/root")]
    for homedir in ssh_homedirs:
        ssh_path = homedir / ".ssh"
        try:
            if ssh_path.is_dir():
                for f in ssh_path.iterdir():
                    if f.is_file():
                        write_artifact(ssh_dir / homedir.name, f.name, read_file(str(f)))
        except PermissionError:
            warn(f"Permission denied: {ssh_path} (skipped)")

    # /etc/init.d scripts list
    write_artifact(d, "initd_scripts.txt", run_cmd("ls -la /etc/init.d/ 2>/dev/null || echo '[not found]'"))

    # Systemd unit files (list)
    write_artifact(d, "systemd_unit_files.txt",
                   run_cmd("find /etc/systemd /usr/lib/systemd -name '*.service' 2>/dev/null | head -200"))

    # .bashrc / .profile for all users (persistence via shell startup)
    startup_dir = d / "shell_startup"
    try:
        home_dirs = list(Path("/home").iterdir()) + [Path("/root")]
    except PermissionError:
        home_dirs = [Path("/root")]
    for homedir in home_dirs:
        for startfile in [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"]:
            fp = homedir / startfile
            try:
                if fp.is_file():
                    write_artifact(startup_dir / homedir.name, startfile, read_file(str(fp)))
            except OSError:
                warn(f"Permission denied: {fp} (skipped)")


def collect_logs(out: Path):
    section("5/8  System Logs")
    d = out / "05_logs"

    log_files = [
        "auth.log", "syslog", "messages", "secure", "kern.log",
        "dmesg", "faillog", "dpkg.log", "apt/history.log", "audit/audit.log",
    ]

    for lf in log_files:
        path = f"/var/log/{lf}"
        content = read_file(path)
        safe_name = lf.replace("/", "_") + ".txt"
        write_artifact(d, safe_name, content)

    # Binary log files via commands
    write_artifact(d, "dmesg_live.txt",   run_cmd("dmesg 2>/dev/null || echo '[dmesg unavailable]'"))
    write_artifact(d, "wtmp.txt",         run_cmd("last -F 2>/dev/null || echo '[wtmp unavailable]'"))
    write_artifact(d, "btmp.txt",         run_cmd("lastb -F 2>/dev/null || echo '[btmp unavailable]'"))
    write_artifact(d, "journalctl.txt",
                   run_cmd("journalctl --no-pager -n 5000 2>/dev/null || echo '[journalctl unavailable]'"))


def collect_shell_history(out: Path):
    section("6/8  Shell History")
    d = out / "06_shell_history"

    history_files = [
        ".bash_history", ".zsh_history", ".sh_history",
        ".python_history", ".mysql_history", ".psql_history",
        ".irb_history", ".node_repl_history",
    ]

    homedirs = []
    try:
        homedirs = list(Path("/home").iterdir())
    except Exception:
        pass
    homedirs.append(Path("/root"))

    for homedir in homedirs:
        try:
            if not homedir.is_dir():
                continue
        except OSError:
            continue
        for hf in history_files:
            fp = homedir / hf
            try:
                if fp.is_file():
                    content = read_file(str(fp))
                    write_artifact(d / homedir.name, hf.lstrip(".") + ".txt", content)
            except OSError:
                warn(f"Permission denied: {fp} (skipped)")

    # Also try current session HISTFILE
    histfile = os.environ.get("HISTFILE", "")
    try:
        if histfile and Path(histfile).is_file():
            write_artifact(d, "current_session_HISTFILE.txt", read_file(histfile))
    except OSError:
        pass


def collect_proc_per_pid(out: Path):
    section("7/8  /proc Per-PID Deep Collection")
    d = out / "07_proc_per_pid"

    proc_path = Path("/proc")
    pid_dirs = [p for p in proc_path.iterdir() if p.name.isdigit()]

    log(f"Found {len(pid_dirs)} running PIDs to collect")

    all_procs = []

    for pid_dir in sorted(pid_dirs, key=lambda p: int(p.name)):
        pid = pid_dir.name
        proc = {"pid": pid}

        proc["cmdline"]  = read_binary_as_text(str(pid_dir / "cmdline"))
        proc["exe"]      = resolve_symlink(str(pid_dir / "exe"))
        proc["status"]   = read_file(str(pid_dir / "status"))
        proc["environ"]  = read_binary_as_text(str(pid_dir / "environ"))
        proc["maps"]     = read_file(str(pid_dir / "maps"))

        # Extract process name from status for display
        name_match = re.search(r"^Name:\s*(.+)$", proc["status"], re.MULTILINE)
        proc["name"] = name_match.group(1).strip() if name_match else "unknown"

        all_procs.append(proc)

    # Write a consolidated summary file (for the AI analyzer)
    summary_lines = []
    summary_lines.append(f"{'PID':<8} {'NAME':<20} {'EXE':<50} {'CMDLINE'}")
    summary_lines.append("-" * 120)
    for p in all_procs:
        cmdline_short = p["cmdline"][:60].replace("\n", " ")
        exe_short     = p["exe"][:48]
        summary_lines.append(f"{p['pid']:<8} {p['name']:<20} {exe_short:<50} {cmdline_short}")

    write_artifact(d, "_process_summary.txt", "\n".join(summary_lines))

    # Write individual PID detail files (grouped, compact)
    detail_lines = []
    for p in all_procs:
        detail_lines.append(f"\n{'='*60}")
        detail_lines.append(f"PID: {p['pid']}  NAME: {p['name']}  EXE: {p['exe']}")
        detail_lines.append(f"CMDLINE: {p['cmdline'][:200]}")

        # Parse key status fields
        for field in ["Uid", "Gid", "PPid", "State", "VmRSS"]:
            match = re.search(rf"^{field}:\s*(.+)$", p["status"], re.MULTILINE)
            if match:
                detail_lines.append(f"{field}: {match.group(1).strip()}")

        # Environ — show non-trivial entries only
        env_entries = [e for e in p["environ"].split() if "=" in e and len(e) < 500]
        if env_entries and env_entries != ["[permission denied]"]:
            detail_lines.append(f"ENVIRON ({len(env_entries)} vars): " +
                                 "  ".join(env_entries[:15]) +
                                 ("..." if len(env_entries) > 15 else ""))

        # Maps — flag anonymous executable regions
        anon_exec = [l for l in p["maps"].splitlines()
                     if "rwxp" in l or "r-xp" in l and "anon" in l.lower()]
        if anon_exec:
            detail_lines.append(f"SUSPICIOUS MAPS ({len(anon_exec)}):")
            for m in anon_exec[:5]:
                detail_lines.append(f"  {m}")

    write_artifact(d, "_process_details.txt", "\n".join(detail_lines))

    ok(f"Collected /proc data for {len(all_procs)} PIDs")


def collect_software(out: Path):
    section("8/8  Software Inventory")
    d = out / "08_software"

    artifacts = {
        "dpkg_installed.txt": run_cmd("dpkg -l 2>/dev/null || echo '[dpkg unavailable]'"),
        "rpm_installed.txt":  run_cmd("rpm -qa 2>/dev/null || echo '[rpm unavailable]'"),
        "pip_installed.txt":  run_cmd("pip3 list 2>/dev/null || pip list 2>/dev/null || echo '[pip unavailable]'"),
        "snap_installed.txt": run_cmd("snap list 2>/dev/null || echo '[snap unavailable]'"),
        "flatpak.txt":        run_cmd("flatpak list 2>/dev/null || echo '[flatpak unavailable]'"),
    }

    for fname, content in artifacts.items():
        write_artifact(d, fname, content)


def collect_suid_sgid(out: Path):
    section("  SUID/SGID Binary Scan")
    d = out / "09_suid_sgid"
    log("Scanning for SUID/SGID binaries (this may take a moment)...")
    result = run_cmd("find / -xdev -perm /6000 -type f 2>/dev/null")
    write_artifact(d, "suid_sgid_binaries.txt", result)


# ─────────────────────────────────────────────────────────────────────────────
# MANIFEST / REPORT
# ─────────────────────────────────────────────────────────────────────────────

def compress_output(out: Path) -> Path | None:
    """
    Compress the output directory into a .tar.gz archive.
    Writes MD5 and SHA256 hash sidecar files alongside the archive.
    Removes the uncompressed directory on success.
    Returns the Path to the archive, or None on failure.
    """
    archive_path = out.parent / (out.name + ".tar.gz")
    log(f"Compressing output to {archive_path.name} ...")

    try:
        with tarfile.open(str(archive_path), "w:gz") as tar:
            tar.add(str(out), arcname=out.name)
        ok(f"Archive created: {archive_path}")
    except Exception as e:
        err(f"Compression failed: {e}")
        return None

    # Compute hashes
    md5    = hashlib.md5()
    sha256 = hashlib.sha256()
    try:
        with open(archive_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
        md5_hex    = md5.hexdigest()
        sha256_hex = sha256.hexdigest()

        hash_path = Path(str(archive_path) + ".hashes.txt")
        hash_path.write_text(
            f"MD5    {md5_hex}  {archive_path.name}\n"
            f"SHA256 {sha256_hex}  {archive_path.name}\n",
            encoding="utf-8"
        )
        ok(f"Hash sidecar: {hash_path.name}")
        print(f"  MD5    : {md5_hex}")
        print(f"  SHA256 : {sha256_hex}")
    except Exception as e:
        warn(f"Could not hash archive: {e}")

    # Remove the uncompressed directory
    try:
        import shutil
        shutil.rmtree(str(out))
        ok(f"Uncompressed directory removed: {out.name}")
    except Exception as e:
        warn(f"Could not remove uncompressed directory: {e}")

    return archive_path


def write_manifest(out: Path, args, start_time: datetime.datetime):
    """Write a JSON manifest describing the collection for the analyzer."""
    end_time = datetime.datetime.now(datetime.timezone.utc)
    elapsed  = (end_time - start_time).total_seconds()

    # Count all files collected
    all_files = list(out.rglob("*"))
    file_count = sum(1 for f in all_files if f.is_file() and f.name != "_signum_manifest.json")

    manifest = {
        "tool":         "signum_collector",
        "version":      "1.0.0",
        "tagline":      "AI-powered signal detection in live Linux artifacts",
        "hostname":     socket.gethostname(),
        "platform":     platform.platform(),
        "kernel":       run_cmd("uname -r"),
        "collection_start": start_time.isoformat(),
        "collection_end":   end_time.isoformat(),
        "elapsed_seconds":  round(elapsed, 2),
        "run_as_root":  os.geteuid() == 0,
        "output_dir":   str(out),
        "files_collected": file_count,
        "errors":       ERRORS,
        "warnings":     WARNINGS,
        "flags": {
            "no_proc":    args.no_proc,
            "no_history": args.no_history,
            "suid_scan":  args.suid_scan,
        },
        "sections": [
            {"id": "01_system_info",       "label": "System Information"},
            {"id": "02_users_auth",        "label": "Users & Authentication"},
            {"id": "03_processes_network", "label": "Processes & Network"},
            {"id": "04_persistence",       "label": "Persistence & Scheduled Tasks"},
            {"id": "05_logs",              "label": "System Logs"},
            {"id": "06_shell_history",     "label": "Shell History",    "skipped": args.no_history},
            {"id": "07_proc_per_pid",      "label": "/proc Per-PID",    "skipped": args.no_proc},
            {"id": "08_software",          "label": "Software Inventory"},
            {"id": "09_suid_sgid",         "label": "SUID/SGID Binaries", "skipped": not args.suid_scan},
        ],
        "analyzer_hint": (
            "Feed this directory to signum_AI_analyzer.py to perform "
            "AI-powered suspicion analysis using Gemini or any OpenAI-compatible LLM."
        ),
    }

    manifest_path = out / "_signum_manifest.json"
    try:
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        ok(f"Manifest written: {manifest_path.name}")
    except Exception as e:
        err(f"Failed to write manifest: {e}")

    return manifest


def print_summary(manifest: dict, out: Path, archive: "Path | None" = None):
    print(f"\n{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"{BOLD}{GREEN}  SIGNUM Collection Complete{RESET}")
    print(f"{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"  Host       : {manifest['hostname']}")
    if archive:
        print(f"  Archive    : {archive}")
    else:
        print(f"  Output     : {out}")
    print(f"  Files      : {manifest['files_collected']}")
    print(f"  Elapsed    : {manifest['elapsed_seconds']}s")
    print(f"  Errors     : {len(ERRORS)}")
    print(f"  Warnings   : {len(WARNINGS)}")
  
    input_arg = str(archive) if archive else str(out)
  


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        prog="signum_collector",
        description="SIGNUM — Live Linux forensic artifact collector"
    )
    parser.add_argument(
        "-o", "--output-dir",
        default="",
        help="Output directory (default: ./SIGNUM_<hostname>_<timestamp>)"
    )
    parser.add_argument(
        "--no-proc",
        action="store_true",
        help="Skip per-PID /proc collection"
    )
    parser.add_argument(
        "--no-history",
        action="store_true",
        help="Skip shell history collection"
    )
    parser.add_argument(
        "--suid-scan",
        action="store_true",
        help="Enable SUID/SGID binary enumeration (slow)"
    )
    parser.add_argument(
        "--no-compress",
        action="store_true",
        help="Keep raw output directory instead of compressing to .tar.gz"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    print(BANNER)

    # Platform check
    if platform.system() != "Linux":
        err("This tool is designed for Linux only.")
        sys.exit(1)

    # Root check
    if os.geteuid() != 0:
        warn("Not running as root — some artifacts (shadow, environ, iptables) will be inaccessible.")
        warn("For full collection, run: sudo python3 dfir_signum_collector.py")

    # Setup output directory
    hostname  = socket.gethostname()
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir   = Path(args.output_dir) if args.output_dir else Path(f"SIGNUM_{hostname}_{timestamp}")
    out_dir   = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    log(f"Host       : {hostname}")
    log(f"Kernel     : {run_cmd('uname -r')}")
    log(f"Output Dir : {out_dir}")
    log(f"Start Time : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    start_time = datetime.datetime.now(datetime.timezone.utc)

    # ── Run all collection modules ──
    collect_system_info(out_dir)
    collect_users_auth(out_dir)
    collect_processes_network(out_dir)
    collect_persistence(out_dir)
    collect_logs(out_dir)

    if not args.no_history:
        collect_shell_history(out_dir)
    else:
        warn("Shell history collection skipped (--no-history)")

    if not args.no_proc:
        collect_proc_per_pid(out_dir)
    else:
        warn("/proc per-PID collection skipped (--no-proc)")

    collect_software(out_dir)

    if args.suid_scan:
        collect_suid_sgid(out_dir)
    else:
        log("SUID/SGID scan skipped (use --suid-scan to enable)")

    # ── Write manifest ──
    manifest = write_manifest(out_dir, args, start_time)

    # ── Compress to .tar.gz ──
    archive = None
    if not args.no_compress:
        section("Compressing Output")
        archive = compress_output(out_dir)
        # If compression succeeded, analyzer reads the archive path directly
        # (analyzer accepts either a dir or .tar.gz path)
    else:
        log("Compression skipped (--no-compress)")

    print_summary(manifest, out_dir, archive)


if __name__ == "__main__":
    main()
