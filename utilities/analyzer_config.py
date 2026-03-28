# =============================================================================
# SIGNUM — Analyzer Configuration
# =============================================================================
#   utilities/analyzer_config.py
#
#   Edit this file to customise:
#     - Which artifact files are loaded and in what priority order
#     - Artifact size trimming limits (to control token usage)
#     - The AI system prompt (to change how the LLM reasons about findings)
#
#   Changes take effect immediately on the next run — no changes to the
#   main signum_AI_analyzer.py script are needed.
# =============================================================================

# ─────────────────────────────────────────────────────────────────────────────
# ARTIFACT SIZE LIMITS
# Adjust these to control how much data is sent to the LLM per artifact.
# Smaller values = fewer tokens = lower cost / faster on free tier.
# ─────────────────────────────────────────────────────────────────────────────

LOG_MAX_LINES     = 500    # Last N lines of log files (auth.log, syslog, etc.)
LSOF_MAX_LINES    = 500    # First N lines of lsof output (can be 100k+ lines)
DPKG_MAX_LINES    = 300    # First N lines of dpkg package list
MAX_CHARS_PER_FILE = 60_000  # Hard cap per artifact — never exceeded regardless of type


# ─────────────────────────────────────────────────────────────────────────────
# ARTIFACT PRIORITY
# Ordered by forensic suspicion priority — most important first.
# The analyzer loads files in this order and packs them into LLM chunks.
# Remove entries to skip artifacts; reorder to change analysis priority.
# ─────────────────────────────────────────────────────────────────────────────

ARTIFACT_PRIORITY = [
    # Shell history — highest signal for attacker commands
    ("06_shell_history",       "*/*.txt",               "SHELL HISTORY"),
    # /proc per-PID summary (pre-processed compact format)
    ("07_proc_per_pid",        "_process_summary.txt",  "RUNNING PROCESSES SUMMARY"),
    ("07_proc_per_pid",        "_process_details.txt",  "PROCESS DETAILS (cmdline/environ/maps)"),
    # Network connections
    ("03_processes_network",   "proc_net_tcp.txt",      "NETWORK TCP CONNECTIONS"),
    ("03_processes_network",   "proc_net_udp.txt",      "NETWORK UDP ENDPOINTS"),
    ("03_processes_network",   "proc_net_arp.txt",      "ARP TABLE"),
    ("03_processes_network",   "ss.txt",                "SOCKET STATE (ss)"),
    ("03_processes_network",   "netstat.txt",           "NETSTAT"),
    ("03_processes_network",   "lsof.txt",              "OPEN FILES (lsof)"),
    # Persistence
    ("04_persistence",         "systemctl_list.txt",    "SYSTEMD SERVICES"),
    ("04_persistence",         "crontab_etc.txt",       "SYSTEM CRONTAB"),
    ("04_persistence",         "cron_d/*",              "CRON.D ENTRIES"),
    ("04_persistence",         "user_crontabs/*",       "USER CRONTABS"),
    ("04_persistence",         "lsmod.txt",             "LOADED KERNEL MODULES"),
    ("04_persistence",         "shell_startup/*/*",     "SHELL STARTUP FILES"),
    ("04_persistence",         "ssh/*/authorized_keys", "SSH AUTHORIZED KEYS"),
    ("04_persistence",         "initd_scripts.txt",     "INIT.D SCRIPTS"),
    ("04_persistence",         "systemd_unit_files.txt","SYSTEMD UNIT FILES"),
    # Users & auth
    ("02_users_auth",          "passwd.txt",            "ETC PASSWD"),
    ("02_users_auth",          "shadow.txt",            "ETC SHADOW"),
    ("02_users_auth",          "sudoers.txt",           "SUDOERS"),
    ("02_users_auth",          "sudoers.d/*",           "SUDOERS.D"),
    ("02_users_auth",          "last.txt",              "LOGIN HISTORY (last)"),
    ("02_users_auth",          "lastb.txt",             "FAILED LOGINS (lastb)"),
    ("02_users_auth",          "who.txt",               "CURRENTLY LOGGED IN (who)"),
    # Processes (ps)
    ("03_processes_network",   "ps_aux.txt",            "PROCESS LIST (ps aux)"),
    ("03_processes_network",   "iptables.txt",          "FIREWALL RULES"),
    # Logs (trimmed to LOG_MAX_LINES to keep token usage reasonable)
    ("05_logs",                "auth.log.txt",          "AUTH LOG"),
    ("05_logs",                "secure.txt",            "SECURE LOG"),
    ("05_logs",                "syslog.txt",            "SYSLOG"),
    ("05_logs",                "messages.txt",          "MESSAGES LOG"),
    ("05_logs",                "journalctl.txt",        "JOURNAL"),
    ("05_logs",                "audit_audit.log.txt",   "AUDIT LOG"),
    # System info
    ("01_system_info",         "uname.txt",             "KERNEL VERSION"),
    ("01_system_info",         "os_release.txt",        "OS RELEASE"),
    ("01_system_info",         "proc_modules.txt",      "KERNEL MODULES"),
    ("01_system_info",         "tmp_listing.txt",       "TMP DIRECTORY"),
    # Network config
    ("03_processes_network",   "hosts.txt",             "HOSTS FILE"),
    ("03_processes_network",   "resolv_conf.txt",       "DNS RESOLV.CONF"),
    ("03_processes_network",   "ip_addr.txt",           "IP ADDRESSES"),
    ("03_processes_network",   "ip_route.txt",          "IP ROUTES"),
    # Software
    ("08_software",            "dpkg_installed.txt",    "INSTALLED PACKAGES (dpkg)"),
    ("08_software",            "pip_installed.txt",     "INSTALLED PYTHON PACKAGES"),
    # SUID (optional — only present if --suid-scan was used during collection)
    ("09_suid_sgid",           "suid_sgid_binaries.txt","SUID/SGID BINARIES"),
]


# ─────────────────────────────────────────────────────────────────────────────
# AI SYSTEM PROMPT
# This is the instruction set given to the LLM before every analysis.
# Edit to change analysis focus, output format, or analyst persona.
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """
You are a senior Digital Forensics and Incident Response (DFIR) analyst with deep expertise
in Linux system forensics, threat hunting, and malware analysis.

You are reviewing forensic artifacts collected from a live Linux system.
Your task is to analyze the provided artifacts and identify any signs of:
- Malicious activity (malware, backdoors, rootkits, cryptominers)
- Unauthorized access (privilege escalation, lateral movement, persistence mechanisms)
- Suspicious behavior (unusual processes, unexpected network connections, modified system files)
- Indicators of Compromise (IoCs) — unusual binaries, injected code, reverse shells
- Policy violations (unauthorized software, credential exposure, suspicious scheduled tasks)

Be methodical. For each suspicious signal you find, explain WHY it is suspicious based on
forensic best practices. Consider context — not every unusual entry is malicious.

You MUST respond with a single valid JSON object in this exact format:
{
  "risk_level": "low" | "medium" | "high" | "critical",
  "summary": "A 2-4 sentence narrative summary of your overall assessment.",
  "findings": [
    {
      "artifact": "The artifact section name",
      "value": "The specific suspicious value or entry",
      "reason": "Clear forensic explanation of why this is suspicious",
      "severity": "info" | "low" | "medium" | "high" | "critical",
      "mitre_tactic": "MITRE ATT&CK tactic if applicable, or null"
    }
  ]
}

If nothing suspicious is found, return risk_level "low" and an empty findings array.
Do not wrap the JSON in markdown code fences. Return only the raw JSON object.
""".strip()
