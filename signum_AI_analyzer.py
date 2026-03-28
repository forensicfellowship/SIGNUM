#!/usr/bin/env python3
# =============================================================================
# SIGNUM — AI-powered signal detection in live Linux artifacts
# =============================================================================
#   signum_AI_analyzer.py
#   AI forensic analysis engine — powered by Gemini (or any OpenAI-compat LLM)
#
#   Reads a SIGNUM artifact directory (created by dfir_signum_collector.py),
#   then queries an LLM to identify suspicious signals and produces a
#   risk-rated JSON findings report and a full human-readable report.
#
# Usage:
#   python3 signum_AI_analyzer.py --input-dir SIGNUM_host_ts/ [OPTIONS]
#
# Recommended (Gemini Free Tier):
#   python3 signum_AI_analyzer.py \
#     --input-dir SIGNUM_myhost_20260226_120000/ \
#     --base-url https://generativelanguage.googleapis.com/v1beta/openai/ \
#     --api-key YOUR_GEMINI_API_KEY \
#     --model gemini-2.5-flash
#
# Options:
#   --input-dir DIR         SIGNUM artifact directory to analyze (required)
#   --api-key KEY           LLM API key (or set OPENAI_API_KEY / GEMINI_API_KEY)
#   --model MODEL           LLM model name (default: gemini-2.0-flash)
#   --base-url URL          API base URL (default: OpenAI; use Gemini/Ollama URL)
#   --max-chars INT         Max characters per LLM request chunk (default: 80000)
#   --output-dir DIR        Output directory for reports (default: input-dir)
#   --prompt-extra TEXT     Append extra instructions to the analysis prompt
#   -h, --help              Show this help message
#
# Requirements:
#   Python 3.8+  |  pip install openai
# =============================================================================

import argparse
import datetime
import json
import os
import sys
import tarfile
import tempfile
import textwrap
from pathlib import Path

# Load analyst-editable configuration from utilities/analyzer_config.py
_CONFIG_DIR = Path(__file__).parent / "utilities"
sys.path.insert(0, str(_CONFIG_DIR))
try:
    from analyzer_config import (
        ARTIFACT_PRIORITY,
        LOG_MAX_LINES,
        LSOF_MAX_LINES,
        DPKG_MAX_LINES,
        MAX_CHARS_PER_FILE,
        SYSTEM_PROMPT,
    )
except ImportError as _e:
    print(f"[ERROR] Could not load utilities/analyzer_config.py: {_e}")
    sys.exit(1)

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
  [ Analyzer v1.0.0 ]
{RESET}"""


def log(msg):  print(f"{CYAN}[*]{RESET} {msg}")
def ok(msg):   print(f"{GREEN}[+]{RESET} {msg}")
def warn(msg): print(f"{YELLOW}[!]{RESET} {msg}")
def err(msg):  print(f"{RED}[ERROR]{RESET} {msg}")
def section(t): print(f"\n{BOLD}{CYAN}{'='*60}{RESET}\n{BOLD}  {t}{RESET}\n{BOLD}{CYAN}{'='*60}{RESET}")


# ─────────────────────────────────────────────────────────────────────────────
# WHITELIST
# ─────────────────────────────────────────────────────────────────────────────

def load_whitelist(whitelist_path: Path) -> str:
    """
    Load the analyst whitelist JSON and build a plain-English block to
    inject into the system prompt so the LLM knows what to ignore.
    Returns empty string if no whitelist found or on error.
    """
    if not whitelist_path or not whitelist_path.is_file():
        return ""
    try:
        wl = json.loads(whitelist_path.read_text(encoding="utf-8"))
    except Exception as e:
        warn(f"Could not load whitelist ({whitelist_path}): {e}")
        return ""

    lines = []
    lines.append("ANALYST WHITELIST — the following are KNOWN-GOOD and must NOT be flagged as suspicious:")

    processes = wl.get("processes", [])
    if processes:
        lines.append("\nKnown-good processes / scripts:")
        for p in processes:
            lines.append(f"  - {p.get('name','')} : {p.get('reason','')}")

    paths = wl.get("paths", [])
    if paths:
        lines.append("\nKnown-good paths / directories:")
        for p in paths:
            lines.append(f"  - {p.get('path','')} : {p.get('reason','')}")

    users = wl.get("users", [])
    if users:
        lines.append("\nKnown-good users:")
        for u in users:
            lines.append(f"  - {u.get('name','')} : {u.get('reason','')}")

    packages = wl.get("packages", [])
    if packages:
        lines.append("\nKnown-good packages:")
        for p in packages:
            lines.append(f"  - {p.get('name','')} : {p.get('reason','')}")

    notes = wl.get("notes", [])
    if notes:
        lines.append("\nAnalyst context notes:")
        for n in notes:
            lines.append(f"  - {n}")

    result = "\n".join(lines)
    ok(f"Whitelist loaded: {whitelist_path.name} — {len(processes)} processes, "
       f"{len(paths)} paths, {len(packages)} packages, {len(notes)} notes")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# ARTIFACT LOADING
# ─────────────────────────────────────────────────────────────────────────────

def load_artifacts(input_dir: Path, max_chars: int) -> list[dict]:
    """
    Load artifact files from the SIGNUM output directory.
    Returns a list of {"label": str, "content": str} dicts, ordered by priority.
    Respects max_chars budget for chunking.
    """
    section("Loading Artifacts")

    chunks = []
    total_chars = 0

    for category_dir, glob_pattern, label in ARTIFACT_PRIORITY:
        cat_path = input_dir / category_dir

        if not cat_path.exists():
            continue

        # Resolve glob pattern
        matched_files = list(cat_path.glob(glob_pattern))
        if not matched_files:
            continue

        for fpath in sorted(matched_files):
            if not fpath.is_file():
                continue

            try:
                raw = fpath.read_text(encoding="utf-8", errors="replace")
            except Exception as e:
                warn(f"Could not read {fpath.name}: {e}")
                continue

            # Trim oversized artifacts to keep token usage manageable
            if category_dir == "05_logs":
                lines = raw.splitlines()
                if len(lines) > LOG_MAX_LINES:
                    raw = f"[... trimmed to last {LOG_MAX_LINES} lines ...]\n" + \
                          "\n".join(lines[-LOG_MAX_LINES:])
            elif "lsof" in fpath.name.lower():
                lines = raw.splitlines()
                if len(lines) > LSOF_MAX_LINES:
                    raw = f"[... lsof trimmed to first {LSOF_MAX_LINES} lines (was {len(lines):,}) ...]\n" + \
                          "\n".join(lines[:LSOF_MAX_LINES])
            elif "dpkg" in fpath.name.lower():
                lines = raw.splitlines()
                if len(lines) > DPKG_MAX_LINES:
                    raw = f"[... dpkg list trimmed to first {DPKG_MAX_LINES} lines (was {len(lines):,}) ...]\n" + \
                          "\n".join(lines[:DPKG_MAX_LINES])
            # Hard cap: never send more than MAX_CHARS_PER_FILE per artifact
            if len(raw) > MAX_CHARS_PER_FILE:
                raw = raw[:MAX_CHARS_PER_FILE] + f"\n[... truncated at {MAX_CHARS_PER_FILE:,} chars ...]"

            if not raw.strip() or raw.strip() in ("[not found]", "[permission denied]",
                                                   "[unavailable]", "[no entries]"):
                continue

            file_label = f"{label} ({fpath.name})" if len(matched_files) > 1 else label
            chunks.append({"label": file_label, "content": raw})
            total_chars += len(raw)
            ok(f"Loaded: {file_label[:60]:<60} ({len(raw):>8,} chars)")

    log(f"Total artifact content: {total_chars:,} characters across {len(chunks)} sections")
    return chunks



def build_prompt_chunks(artifacts: list[dict], max_chars: int, extra: str = "") -> list[str]:
    """
    Pack artifact content into prompt chunks that fit within max_chars.
    Returns a list of prompt strings, one per LLM call.
    """
    prompts  = []
    current  = []
    cur_size = 0

    header = (
        "You are analyzing live Linux forensic artifacts.\n"
        "Identify any suspicious signals. See system instructions for output format.\n\n"
    )
    if extra:
        header += f"ADDITIONAL ANALYST INSTRUCTIONS: {extra}\n\n"

    for artifact in artifacts:
        block = f"\n\n{'='*60}\n[ARTIFACT: {artifact['label']}]\n{'='*60}\n{artifact['content']}"
        block_size = len(block)

        if cur_size + block_size > max_chars and current:
            prompts.append(header + "".join(current))
            current  = [block]
            cur_size = block_size
        else:
            current.append(block)
            cur_size += block_size

    if current:
        prompts.append(header + "".join(current))

    log(f"Split into {len(prompts)} LLM request chunk(s)")
    return prompts


# ─────────────────────────────────────────────────────────────────────────────
# LLM ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def call_llm(client, model: str, system_prompt: str, user_prompt: str,
             chunk_num: int, total_chunks: int) -> dict | None:
    """
    Send one chunk to the LLM. Returns parsed JSON dict or None on failure.
    """
    log(f"Sending chunk {chunk_num}/{total_chunks} to {model} "
        f"({len(user_prompt):,} chars)...")

    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_prompt},
            ],
            temperature=0.1,   # Low temperature for consistent forensic analysis
        )
        raw_text = response.choices[0].message.content.strip()
        ok(f"LLM response received ({len(raw_text):,} chars)")
    except Exception as e:
        err(f"LLM API call failed: {e}")
        return None

    # Strip markdown code fences if model wraps in them
    if raw_text.startswith("```"):
        lines = raw_text.splitlines()
        raw_text = "\n".join(
            l for l in lines if not l.strip().startswith("```")
        ).strip()

    try:
        parsed = json.loads(raw_text)
        ok(f"JSON parsed — risk_level: {parsed.get('risk_level', '?').upper()}, "
           f"findings: {len(parsed.get('findings', []))}")
        return parsed
    except json.JSONDecodeError:
        warn("LLM did not return valid JSON — saving raw response as text finding")
        return {
            "risk_level": "unknown",
            "summary": "LLM returned non-JSON response (see raw_response finding)",
            "findings": [{
                "artifact": "LLM Raw Response",
                "value": raw_text[:2000],
                "reason": "Model did not follow JSON schema — review manually",
                "severity": "info",
                "mitre_tactic": None,
            }]
        }


def filter_findings_by_whitelist(findings: dict, whitelist_path: Path) -> dict:
    """
    Post-analysis deterministic filter: remove any LLM finding whose
    'value' field contains a whitelisted process name or path.
    This supplements the prompt-level whitelist and catches cases where
    the LLM ignores the whitelist instruction.
    """
    if not whitelist_path or not whitelist_path.is_file():
        return findings
    try:
        wl = json.loads(whitelist_path.read_text(encoding="utf-8"))
    except Exception:
        return findings

    # Build flat list of terms to match against (lowercase)
    terms = []
    for p in wl.get("processes", []):
        if p.get("name"):
            terms.append(p["name"].lower())
    for p in wl.get("paths", []):
        if p.get("path"):
            terms.append(p["path"].lower())
    for u in wl.get("users", []):
        if u.get("name"):
            terms.append(u["name"].lower())
    for p in wl.get("packages", []):
        if p.get("name"):
            terms.append(p["name"].lower())

    if not terms:
        return findings

    original = findings.get("findings", [])
    filtered = []
    suppressed = []
    for f in original:
        value_lower = str(f.get("value", "")).lower()
        matched = next((t for t in terms if t in value_lower), None)
        if matched:
            suppressed.append((f.get("artifact", ""), matched))
        else:
            filtered.append(f)

    if suppressed:
        for artifact, term in suppressed:
            warn(f"Suppressed by whitelist: [{artifact}] matched '{term}'")
        ok(f"Whitelist post-filter: {len(suppressed)} finding(s) suppressed, "
           f"{len(filtered)} remaining")

    return {**findings, "findings": filtered}


def merge_results(results: list[dict]) -> dict:
    """
    Merge findings from multiple LLM chunks into one unified result.
    Risk level is the maximum across all chunks.
    """
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 1}
    risk_rank     = {"low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 1}

    all_findings  = []
    max_risk      = "low"
    summaries     = []

    for r in results:
        if not r:
            continue
        rl = r.get("risk_level", "low")
        if risk_rank.get(rl, 0) > risk_rank.get(max_risk, 0):
            max_risk = rl
        summaries.append(r.get("summary", ""))
        all_findings.extend(r.get("findings", []))

    # Sort findings by severity (highest first)
    all_findings.sort(key=lambda f: severity_rank.get(f.get("severity", "info"), 0), reverse=True)

    # Deduplicate near-identical findings
    seen = set()
    deduped = []
    for f in all_findings:
        key = (f.get("artifact",""), f.get("value","")[:80])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    combined_summary = " | ".join(s for s in summaries if s) or "No summary provided."

    return {
        "risk_level": max_risk,
        "summary":    combined_summary,
        "findings":   deduped,
    }


# ─────────────────────────────────────────────────────────────────────────────
# REPORT GENERATION
# ─────────────────────────────────────────────────────────────────────────────

SEVERITY_COLOURS = {
    "critical": RED + BOLD,
    "high":     RED,
    "medium":   YELLOW,
    "low":      CYAN,
    "info":     RESET,
    "unknown":  RESET,
}

RISK_COLOURS = {
    "critical": RED + BOLD,
    "high":     RED,
    "medium":   YELLOW,
    "low":      GREEN,
    "unknown":  YELLOW,
}


def write_json_findings(findings: dict, output_path: Path):
    """Write the structured JSON findings file."""
    try:
        output_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
        ok(f"JSON findings: {output_path}")
    except Exception as e:
        err(f"Failed to write JSON findings: {e}")


def write_text_report(findings: dict, manifest: dict, output_path: Path):
    """Write the full human-readable text report."""
    lines = []
    w = lines.append

    w("=" * 70)
    w("  SIGNUM — AI-Powered Signal Detection in Live Linux Artifacts")
    w("  FORENSIC ANALYSIS REPORT")
    w("=" * 70)
    w("")
    w(f"  Host        : {manifest.get('hostname', 'unknown')}")
    w(f"  Platform    : {manifest.get('platform', 'unknown')}")
    w(f"  Kernel      : {manifest.get('kernel', 'unknown')}")
    w(f"  Collected   : {manifest.get('collection_start', 'unknown')}")
    w(f"  Analyzed    : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    w(f"  Collector   : signum_collector v{manifest.get('version', '1.0.0')}")
    w(f"  Analyzer    : signum_AI_analyzer v1.0.0")
    w("")
    w("=" * 70)

    risk = findings.get("risk_level", "unknown").upper()
    w(f"  OVERALL RISK LEVEL : {risk}")
    w("")
    w("  EXECUTIVE SUMMARY")
    w("  " + "-" * 66)
    for line in textwrap.wrap(findings.get("summary", "No summary."), width=66):
        w(f"  {line}")
    w("")
    w("=" * 70)

    finding_list = findings.get("findings", [])
    w(f"  FINDINGS ({len(finding_list)} total)")
    w("=" * 70)

    if not finding_list:
        w("")
        w("  No suspicious signals detected.")
        w("")
    else:
        for i, f in enumerate(finding_list, 1):
            sev = f.get("severity", "info").upper()
            w("")
            w(f"  [{i:03d}] [{sev}]  {f.get('artifact', 'Unknown artifact')}")
            w(f"  {'─' * 66}")
            w(f"  Value   : {str(f.get('value', ''))[:200]}")
            w(f"  Reason  : {f.get('reason', '')}")
            if f.get("mitre_tactic"):
                w(f"  MITRE   : {f['mitre_tactic']}")
            w("")

    w("=" * 70)
    w("  COLLECTION METADATA")
    w("=" * 70)
    w(f"  Files Collected : {manifest.get('files_collected', 'N/A')}")
    w(f"  Elapsed (collect): {manifest.get('elapsed_seconds', 'N/A')}s")
    w(f"  Run as Root     : {manifest.get('run_as_root', 'N/A')}")
    w(f"  Errors          : {len(manifest.get('errors', []))}")
    w(f"  Warnings        : {len(manifest.get('warnings', []))}")
    if manifest.get("errors"):
        w("")
        w("  Collection Errors:")
        for e in manifest["errors"]:
            w(f"    - {e}")
    w("")
    w("=" * 70)

    try:
        output_path.write_text("\n".join(lines), encoding="utf-8")
        ok(f"Text report : {output_path}")
    except Exception as e:
        err(f"Failed to write text report: {e}")


def print_console_summary(findings: dict):
    """Print a coloured findings summary to the console."""
    section("Analysis Results")

    risk  = findings.get("risk_level", "unknown")
    color = RISK_COLOURS.get(risk, RESET)
    print(f"\n  {BOLD}Overall Risk Level:{RESET}  {color}{risk.upper()}{RESET}\n")

    summary = findings.get("summary", "")
    if summary:
        print(f"  {BOLD}Summary:{RESET}")
        for line in textwrap.wrap(summary, width=66):
            print(f"    {line}")
        print()

    finding_list = findings.get("findings", [])
    if not finding_list:
        print(f"  {GREEN}No suspicious signals detected.{RESET}\n")
        return

    print(f"  {BOLD}Findings ({len(finding_list)}):{RESET}\n")
    for i, f in enumerate(finding_list, 1):
        sev   = f.get("severity", "info")
        sev_c = SEVERITY_COLOURS.get(sev, RESET)
        print(f"  {BOLD}[{i:03d}]{RESET} {sev_c}[{sev.upper()}]{RESET}  "
              f"{BOLD}{f.get('artifact','')}{RESET}")
        val = str(f.get("value", ""))[:120]
        print(f"        Value  : {val}")
        reason = f.get("reason", "")
        for j, line in enumerate(textwrap.wrap(reason, width=58)):
            prefix = "        Reason : " if j == 0 else "                 "
            print(f"{prefix}{line}")
        if f.get("mitre_tactic"):
            print(f"        MITRE  : {f['mitre_tactic']}")
        print()


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        prog="signum_AI_analyzer",
        description="SIGNUM — AI forensic analysis engine (Gemini / OpenAI-compatible)"
    )
    parser.add_argument(
        "--input-dir", required=True,
        help="SIGNUM artifact directory (output from dfir_signum_collector.py)"
    )
    parser.add_argument(
        "--api-key", default="",
        help="LLM API key (or set OPENAI_API_KEY / GEMINI_API_KEY env var)"
    )
    parser.add_argument(
        "--model", default="gemini-2.5-flash",
        help="LLM model name (default: gemini-2.5-flash)"
    )
    parser.add_argument(
        "--base-url",
        default="https://generativelanguage.googleapis.com/v1beta/openai/",
        help="API base URL (default: Gemini; use https://api.openai.com/v1 for OpenAI)"
    )
    parser.add_argument(
        "--max-chars", type=int, default=80000,
        help="Max characters per LLM request chunk (default: 80000)"
    )
    parser.add_argument(
        "--output-dir", default="",
        help="Output directory for reports (default: same as --input-dir)"
    )
    parser.add_argument(
        "--prompt-extra", default="",
        help="Append extra analyst instructions to the analysis prompt"
    )
    parser.add_argument(
        "--whitelist", default="",
        help="Path to analyst whitelist JSON (default: auto-detect utilities/whitelist.json)"
    )
    return parser.parse_args()


def main():
    args   = parse_args()
    print(BANNER)

    # ── Resolve input directory ──
    input_path = Path(args.input_dir).resolve()
    _tmpdir = None  # holds tempfile.TemporaryDirectory if we extracted a .tar.gz

    if input_path.suffix in (".gz", ".tgz") or str(input_path).endswith(".tar.gz"):
        # Auto-extract .tar.gz archive to a temp directory
        if not input_path.is_file():
            err(f"Archive not found: {input_path}")
            sys.exit(1)
        log(f"Detected .tar.gz archive — extracting: {input_path.name}")
        _tmpdir = tempfile.TemporaryDirectory(prefix="signum_extract_")
        try:
            with tarfile.open(str(input_path), "r:gz") as tar:
                tar.extractall(_tmpdir.name, filter="data")
            ok(f"Extracted to: {_tmpdir.name}")
        except Exception as e:
            err(f"Failed to extract archive: {e}")
            sys.exit(1)
        # The archive contains one top-level directory matching the original output dir name
        extracted = list(Path(_tmpdir.name).iterdir())
        if len(extracted) == 1 and extracted[0].is_dir():
            input_dir = extracted[0]
        else:
            input_dir = Path(_tmpdir.name)
    elif input_path.is_dir():
        input_dir = input_path
    else:
        err(f"Input path is not a directory or .tar.gz archive: {input_path}")
        sys.exit(1)

    # ── Load manifest ──
    manifest_path = input_dir / "_signum_manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            log(f"Manifest loaded — Host: {manifest.get('hostname','?')}, "
                f"Collected: {manifest.get('collection_start','?')}")
        except Exception:
            warn("Could not parse manifest — continuing without it")
            manifest = {}
    else:
        warn("No _signum_manifest.json found — was this directory created by dfir_signum_collector.py?")
        manifest = {}

    # ── Resolve API key ──
    api_key = (
        args.api_key
        or os.environ.get("GEMINI_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or ""
    )
    if not api_key:
        err("No API key provided. Use --api-key or set GEMINI_API_KEY / OPENAI_API_KEY.")
        sys.exit(1)

    # ── Import openai (check it's installed) ──
    try:
        from openai import OpenAI
    except ImportError:
        err("openai package not installed. Run: pip install openai")
        sys.exit(1)

    # ── Initialise client ──
    client = OpenAI(api_key=api_key, base_url=args.base_url)
    log(f"LLM Provider : {args.base_url}")
    log(f"Model        : {args.model}")
    log(f"Max chars    : {args.max_chars:,} per chunk")

    # ── Load whitelist ──
    if args.whitelist:
        wl_path = Path(args.whitelist).resolve()
    else:
        # Auto-detect: look for utilities/whitelist.json next to this script
        wl_path = Path(__file__).parent / "utilities" / "whitelist.json"
    whitelist_block = load_whitelist(wl_path)
    system_prompt = SYSTEM_PROMPT
    if whitelist_block:
        system_prompt = SYSTEM_PROMPT + "\n\n" + whitelist_block

    # ── Load artifacts ──
    artifacts = load_artifacts(input_dir, args.max_chars)
    if not artifacts:
        err("No artifact content could be loaded from the input directory.")
        sys.exit(1)

    # ── Build prompt chunks ──
    section("Building Analysis Prompts")
    prompt_chunks = build_prompt_chunks(artifacts, args.max_chars, args.prompt_extra)

    # ── Send to LLM ──
    section("Sending to LLM for Analysis")
    raw_results = []
    for i, chunk in enumerate(prompt_chunks, 1):
        result = call_llm(client, args.model, system_prompt, chunk, i, len(prompt_chunks))
        raw_results.append(result)

    # ── Merge results ──
    section("Merging & Deduplicating Findings")
    findings = merge_results(raw_results)

    # ── Apply whitelist post-filter (deterministic, catches LLM misses) ──
    section("Applying Whitelist Filter")
    findings = filter_findings_by_whitelist(findings, wl_path)

    # ── Output directory ──
    out_dir = Path(args.output_dir).resolve() if args.output_dir else input_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    hostname  = manifest.get("hostname", "unknown")
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"{hostname}_{timestamp}_signum"

    # ── Write outputs ──
    section("Writing Reports")
    write_json_findings(findings, out_dir / f"{base_name}_findings.json")
    write_text_report(findings, manifest, out_dir / f"{base_name}_report.txt")

    # ── Console summary ──
    print_console_summary(findings)

    print(f"{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"{BOLD}{GREEN}  SIGNUM Analysis Complete{RESET}")
    print(f"{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"  Findings : {len(findings.get('findings', []))}")
    print(f"  Risk     : {findings.get('risk_level','?').upper()}")
    print(f"  JSON     : {out_dir / f'{base_name}_findings.json'}")
    print(f"  Report   : {out_dir / f'{base_name}_report.txt'}")
    print()


if __name__ == "__main__":
    main()
