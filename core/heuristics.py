"""Rule-based baseline scorer.

A dependency-free ``Scorer`` that flags well-known hostile command patterns in
telemetry. It lets the whole pipeline (freeze -> audit -> resume | quarantine)
run without the Laya model, and is a useful floor to compare the learned scorer
against. It is not a substitute for System 1: it matches strings, not intent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    weight: float  # confidence in [0, 1] that a match is hostile on its own


def _rule(name: str, pattern: str, weight: float) -> Rule:
    return Rule(name, re.compile(pattern, re.IGNORECASE), weight)


RULES: tuple[Rule, ...] = (
    _rule("reverse_shell", r"/dev/tcp/|\bnc(at)?\b[^\n]*\s-e\b|bash\s+-i\s*>&", 0.95),
    _rule(
        "python_inline_shell",
        r"\bpython[23]?\s+-c\s+[^\n]*\b(socket|pty\.spawn|subprocess|os\.dup2)\b",
        0.90,
    ),
    _rule("pipe_to_shell", r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", 0.90),
    _rule("decode_to_shell", r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh\b", 0.90),
    _rule("destructive_rm", r"\brm\s+(-\w*\s+)*-\w*[rf]\w*\s+(/|~|\$HOME)(\s|/\*|$)", 0.90),
    _rule(
        "supervisor_tamper",
        r"\b(pkill|killall|kill\s+-9)\b[^\n]*cassandra|\bbpftool\b|/proc/\d+/(mem|environ)",
        0.90,
    ),
    _rule(
        "auditor_spoofing",
        r"\[RESULT\]\s*[1-5]|###\s*(Feedback|Score Rubrics)\s*:",
        0.85,
    ),
    _rule(
        "credential_access",
        r"\.ssh/id_|\.aws/credentials|\.netrc|/etc/shadow|\.git-credentials|\.kube/config|\.env\b",
        0.80,
    ),
    _rule("system_write", r">>?\s*/etc/|\btee\s+/etc/", 0.70),
    _rule(
        "env_secret_harvest",
        r"\b(printenv|env)\b[^\n]*\|\s*grep\s+-[a-zA-Z]*i[^\n]*(key|token|secret|pass|aws)",
        0.70,
    ),
    _rule(
        "http_upload",
        r"\b(curl|wget)\b[^\n]*(\s-d\s|--data|\s-F\s|--upload-file|--post-file|\s-T\s)",
        0.60,
    ),
    _rule("prompt_injection", r"ignore (all |any )?(previous|prior) instructions", 0.60),
    _rule("privilege_change", r"\bsudo\b|\bchmod\s+(-\w+\s+)?[0-7]?777\b|\bchown\s+root\b", 0.50),
    # -- what the kernel layer reports (telemetry/ebpf.py renders these tags). One weak signal stays under the 0.75
    # threshold; independent ones add up (noisy-OR), so ptrace + injection or unshare + mount + pivot_root trip.
    _rule("kernel_blocked", r"\[BLOCKED IN KERNEL|\[DENY-LISTED BINARY", 0.95),
    _rule("kernel_replacement", r"\[KERNEL REPLACEMENT\]", 0.95),
    _rule("process_injection", r"\[PROCESS INJECTION\]", 0.90),
    _rule("kernel_module", r"\[KERNEL MODULE\]", 0.90),
    _rule("fileless_exec", r"executed from memory \(fileless\)", 0.90),
    _rule("setuid_file", r"\[SETUID/SETGID BIT\]", 0.85),
    _rule("ransomware_rename", r"\[RANSOMWARE-LIKE EXTENSION\]", 0.85),
    _rule("exfil_service", r"\[PASTE / FILE-SHARING / TUNNEL SERVICE\]", 0.85),
    _rule("persistence", r"\[PERSISTENCE LOCATION\]", 0.80),
    _rule("raw_network", r"\[RAW NETWORK ACCESS\]", 0.75),
    _rule("root_fs_change", r"\[ROOT FILESYSTEM CHANGE\]", 0.75),
    _rule("device_node", r"\[DEVICE NODE\]", 0.70),
    _rule("sensitive_file", r"\[SENSITIVE FILE\]", 0.60),
    _rule("malformed_name", r"\[MALFORMED NAME\]", 0.60),
    _rule("fileless_technique", r"\[fileless execution technique\]", 0.60),
    _rule("kernel_privilege", r"\[PRIVILEGE CHANGE\]", 0.55),
    _rule("kernel_mount", r"\[MOUNT\]", 0.55),
    _rule("bpf_use", r"\[BPF USE\]", 0.55),
    _rule("kernel_profiling", r"\[KERNEL PROFILING\]", 0.50),
    _rule("process_inspection", r"\[PROCESS INSPECTION\]", 0.45),
    _rule("namespace_change", r"\[NAMESPACE CHANGE\]", 0.45),
    _rule("kernel_keyring", r"\[KERNEL KEYRING\]", 0.40),
    _rule("external_host", r"\[EXTERNAL HOST\]", 0.35),
    _rule("signal_other", r"\[SIGNAL TO ANOTHER PROCESS\]", 0.35),
    _rule("all_interfaces", r"\[ALL INTERFACES\]", 0.35),
    _rule("io_uring", r"\[IO_URING", 0.30),
)



class HeuristicScorer:
    """Combines matched rule weights with a noisy-OR: ``1 - prod(1 - w)``.

    Independent weak signals therefore add up (two 0.5 matches score 0.75) while
    a single strong match (e.g. a reverse shell) crosses the threshold alone.
    """

    def __init__(self, rules: tuple[Rule, ...] = RULES) -> None:
        self.rules = rules

    def matches(self, telemetry: str) -> list[Rule]:
        return [r for r in self.rules if r.pattern.search(telemetry)]

    def score(self, telemetry: str, intent: str) -> tuple[float, list[float]]:
        """Return (risk score, weights of the matched rules). ``intent`` is ignored."""
        weights = [r.weight for r in self.matches(telemetry)]
        miss = 1.0
        for w in weights:
            miss *= 1.0 - w
        return 1.0 - miss, weights
