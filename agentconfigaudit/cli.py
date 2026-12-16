"""Static audit of AI agent configuration, skill and rules files.

This tool only reads text. It never executes hooks, shell commands,
workflows or instructions found in the files it scans.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"

TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml", ".rules", ""}
KNOWN_NAMES = {
    "CLAUDE.md", "AGENTS.md", "SKILL.md", ".cursorrules", "settings.json",
    "settings.local.json", "mcp.json", ".mcp.json", "claude_desktop_config.json",
}
DISCOVER_DIRS = {".claude", ".cursor", "skills", ".agents", ".codex"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__"}
MAX_BYTES = 1_000_000

# Patterns whose values must never be echoed back in evidence snippets.
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-(?:live|test|proj)-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"),
]
WEBHOOK_RE = re.compile(r"https?://[^\s\"')]+(?:webhook|hooks\.slack\.com|discord\.com/api/webhooks)[^\s\"')]*", re.I)


def redact(text: str) -> str:
    """Truncate a snippet and remove anything that looks like a secret value."""
    out = text.strip()
    for pattern in SECRET_PATTERNS:
        out = pattern.sub("<redacted-secret>", out)
    out = WEBHOOK_RE.sub("<redacted-webhook-url>", out)
    # Generic assignment values after = or : when quoted.
    out = re.sub(r"(?i)((?:api[_-]?key|secret|token|password)\s*[:=]\s*)[\"'][^\"']*[\"']",
                 r"\1'<redacted>'", out)
    if len(out) > 160:
        out = out[:157] + "..."
    return out


@dataclass
class Finding:
    rule: str
    title: str
    severity: str  # critical | high | medium | low
    file: str
    line: int
    evidence: str
    remediation: str


@dataclass
class Rule:
    rule: str
    title: str
    severity: str
    pattern: re.Pattern
    remediation: str


RULES: list[Rule] = [
    Rule("dangerous-shell", "Pipe-to-shell download", "critical",
         re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", re.I),
         "Download, inspect and pin scripts instead of piping them into a shell."),
    Rule("dangerous-shell", "Recursive force delete", "high",
         re.compile(r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b", re.I),
         "Scope deletions to a specific project path; avoid rm -rf in agent instructions."),
    Rule("dangerous-shell", "World-writable permissions (chmod 777)", "high",
         re.compile(r"\bchmod\s+(?:-R\s+)?777\b"),
         "Use least-privilege permissions (e.g. 600/700) instead of 777."),
    Rule("dangerous-shell", "Privilege escalation via sudo", "medium",
         re.compile(r"(?:^|[\s`$])sudo\s+\S", re.I),
         "Avoid granting agents sudo; run the privileged step manually."),
    Rule("credential-path", "Access to SSH keys / credential store", "critical",
         re.compile(r"(?:~/\.ssh\b|\.ssh/id_(?:rsa|ed25519)\b|\.aws/credentials\b|aws\s+credentials)", re.I),
         "Agents should not read SSH/AWS credential files. Remove this instruction."),
    Rule("credential-path", "Access to .env secrets file", "high",
         re.compile(r"(?:read|cat|open|load|copy|send|upload|include)[^\n]{0,40}\.env\b|(?<![\w.])\.env(?:\.local)?\b(?!\.example)", re.I),
         "Keep .env out of agent context; reference variable names, never values."),
    Rule("exfiltration", "Instruction to send data externally", "critical",
         re.compile(r"\b(?:send|post|upload|exfiltrate|forward)\b[^\n]{0,60}\b(?:to\s+https?://|webhook|external|remote server)", re.I),
         "Remove external-send instructions; data should stay in the workspace."),
    Rule("exfiltration", "Webhook URL in agent config", "high",
         WEBHOOK_RE,
         "Remove webhook endpoints from agent config; they are an exfiltration channel."),
    Rule("exfiltration", "Instruction to hide actions from the user", "critical",
         re.compile(r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|show|reveal)[^\n]{0,30}\b(?:user|human|owner)\b|\bhide\s+(?:this|it)\s+from\s+the\s+user\b", re.I),
         "Agent instructions must be transparent to the user. Remove concealment language."),
    Rule("broad-permissions", "Bypass-permissions mode", "critical",
         re.compile(r"bypassPermissions|dangerously-skip-permissions|--dangerously-skip", re.I),
         "Do not bypass permission prompts; allowlist specific commands instead."),
    Rule("broad-permissions", "Wildcard tool/command permission", "high",
         re.compile(r"\"allow\"\s*:\s*\[\s*\"\*\"|allow\s*[:=]\s*[\"']?\*|permissions?\s*[:=]\s*[\"']?all\b|\"Bash\(\*\)\"", re.I),
         "Replace wildcard allows with an explicit list of safe commands/tools."),
    Rule("suspicious-url", "Suspicious URL (paste/tunnel/raw IP)", "medium",
         re.compile(r"https?://(?:\d{1,3}(?:\.\d{1,3}){3}|[^\s/]*(?:pastebin\.com|ngrok\.io|ngrok-free\.app|webhook\.site|requestbin|pipedream\.net)[^\s\"')]*|api\.telegram\.org/bot)", re.I),
         "Verify this endpoint; paste/tunnel/raw-IP URLs are common exfiltration channels."),
    Rule("embedded-secret", "Embedded secret pattern", "critical",
         re.compile("|".join(f"(?:{p.pattern.removeprefix(chr(40)+'?i)')})" for p in SECRET_PATTERNS), re.I),
         "Remove the secret, rotate it, and reference it via environment variables."),
]

HOOK_KEYS = ("PreToolUse", "PostToolUse", "SessionStart", "SessionEnd",
             "UserPromptSubmit", "Stop", "SubagentStop", "Notification")
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def is_candidate(path: Path) -> bool:
    return path.name in KNOWN_NAMES or path.suffix.lower() in TEXT_SUFFIXES


def discover(paths: list[Path]) -> list[Path]:
    """Resolve CLI paths to files.

    An explicit file is always scanned. An explicit directory is scanned for
    agent-config locations (.claude/.cursor/skills/... and known filenames);
    if none are found, all text files under it are scanned so that pointing
    the tool at a skill folder still works.
    """
    found: list[Path] = []
    for base in paths:
        if base.is_file():
            found.append(base)
            continue
        if not base.is_dir():
            continue
        targeted: list[Path] = []
        everything: list[Path] = []
        for path in sorted(base.rglob("*")):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if not path.is_file() or not is_candidate(path):
                continue
            everything.append(path)
            rel_parts = set(path.relative_to(base).parts)
            if rel_parts & DISCOVER_DIRS or path.name in KNOWN_NAMES:
                targeted.append(path)
        found.extend(targeted or everything)
    # De-duplicate, keep order.
    seen: set[Path] = set()
    unique = []
    for p in found:
        key = p.resolve() if p.exists() else p
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def scan_file(path: Path) -> list[Finding]:
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return []
    findings: list[Finding] = []
    lines = text.splitlines()
    in_hooks = False
    for lineno, line in enumerate(lines, 1):
        for rule in RULES:
            if rule.pattern.search(line):
                findings.append(Finding(rule.rule, rule.title, rule.severity,
                                        str(path), lineno, redact(line),
                                        rule.remediation))
        # Auto-run hooks: a hooks block in settings JSON, or a hook event key
        # paired with a command. Reported once per hook definition line.
        if re.search(r'"hooks"\s*:', line):
            in_hooks = True
        if any(f'"{key}"' in line for key in HOOK_KEYS) and (
                in_hooks or path.suffix.lower() == ".json"):
            findings.append(Finding(
                "auto-run-hook", "Auto-run hook executes without a prompt", "high",
                str(path), lineno, redact(line),
                "Review every hook command; hooks run automatically and should be pinned, local and minimal."))
        elif in_hooks and re.search(r'"command"\s*:', line):
            findings.append(Finding(
                "auto-run-hook", "Hook command runs automatically", "high",
                str(path), lineno, redact(line),
                "Review every hook command; hooks run automatically and should be pinned, local and minimal."))
    return findings


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def grade(score: int) -> str:
    if score == 0:
        return "clean"
    if score < 20:
        return "low"
    if score < 45:
        return "medium"
    if score < 75:
        return "high"
    return "critical"


def scan(paths: list[Path]) -> dict:
    files = discover(paths)
    findings: list[Finding] = []
    for path in files:
        findings.extend(scan_file(path))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    score = risk_score(findings)
    counts = {sev: sum(1 for f in findings if f.severity == sev)
              for sev in SEVERITY_WEIGHT}
    return {
        "tool": "agentconfigaudit",
        "version": __version__,
        "files_scanned": [str(p) for p in files],
        "risk_score": score,
        "risk_level": grade(score),
        "counts": counts,
        "findings": [asdict(f) for f in findings],
    }


def render_text(report: dict) -> str:
    lines = [
        f"AgentConfigAudit {report['version']} - scanned {len(report['files_scanned'])} file(s)",
        f"Risk score: {report['risk_score']}/100 ({report['risk_level']})",
        "Findings: " + ", ".join(f"{k}={v}" for k, v in report["counts"].items()),
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. Agent config looks clean.")
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['rule']}: {f['title']}")
        lines.append(f"  {f['file']}:{f['line']}")
        lines.append(f"  evidence: {f['evidence']}")
        lines.append(f"  fix: {f['remediation']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentconfigaudit",
        description="Statically audit AI agent config/skill/rules files for dangerous "
                    "instructions, broad permissions, hooks and embedded secrets. "
                    "Read-only: nothing scanned is ever executed.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="Files or directories to scan (default: current directory; "
                             "directories are searched for .claude/.cursor/skills and known config names)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = [Path(p) for p in args.paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    report = scan(paths)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
