"""Markdown report with redacted evidence."""
import re

from apiguard.runner import Finding

INFO = {
    "BOLA": ("API1:2023 Broken Object Level Authorization", "CWE-639",
             "Any logged-in user can read other users' objects by changing the ID in the URL.",
             "On the server, check that the object belongs to the current user. Return 403 or 404 if not."),
    "BFLA": ("API5:2023 Broken Function Level Authorization", "CWE-285",
             "Normal users can call admin-only functions.",
             "Enforce role checks on the server for every admin endpoint, and deny by default."),
    "MISSING_AUTH": ("API2:2023 Broken Authentication", "CWE-306",
                     "The endpoint works without a valid token.",
                     "Require and validate a token on this endpoint. Reject missing or invalid tokens with 401."),
}

ORDER = ["confirmed", "likely", "needs_review", "not_vulnerable"]

SECRET_PATTERNS = [
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[REDACTED_JWT]"),
    (re.compile(r'("(?:password|secret|token|auth_token)"\s*:\s*")[^"]*', re.I), r"\1[REDACTED]"),
]


def redact(text: str, tokens: list[str] | None = None) -> str:
    for token in tokens or []:
        if token:
            text = text.replace(token, "[REDACTED_TOKEN]")
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def render_markdown(findings: list[Finding], target: str) -> str:
    counts = {v: sum(f.verdict == v for f in findings) for v in ORDER}
    lines = ["# APIGuard report", "", f"Target: `{target}`", "",
             "| Verdict | Count |", "|---|---|"]
    lines += [f"| {v} | {counts[v]} |" for v in ORDER]

    issues = sorted((f for f in findings if f.verdict != "not_vulnerable"),
                    key=lambda f: ORDER.index(f.verdict))
    for n, f in enumerate(issues, 1):
        owasp, cwe, impact, fix = INFO[f.check]
        method = f.endpoint.split(" ", 1)[0]
        lines += [
            "", f"## {n}. {f.check}: {f.endpoint} as {f.attacker} ({f.verdict})", "",
            f"- **OWASP:** {owasp}",
            f"- **CWE:** {cwe}",
            f"- **Request:** `{method} {f.path}` as `{f.attacker}`",
            f"- **Expected:** blocked (401/403/404). **Got:** {f.attacker_status} "
            f"(authorized user got {f.owner_status})",
            f"- **Impact:** {impact}",
            f"- **Fix:** {fix}",
            "", "Response evidence (redacted):", "", "```", f.attacker_body_preview, "```",
        ]

    passed = [f for f in findings if f.verdict == "not_vulnerable"]
    if passed:
        lines += ["", "## Checks that passed", ""]
        lines += [f"- {f.check} `{f.endpoint}` as {f.attacker} -> {f.attacker_status}" for f in passed]
    return "\n".join(lines) + "\n"