"""credplane - credential-scope × egress-sink intersection auditor.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("CP001", 'secret-scoped kit reaches network', "critical", 'kit holding secrets also has an outbound network capability'),
    Rule("CP002", 'credential in agent-readable config', "high", 'credential is stored in a config the agent can read'),
    Rule("CP003", 'no egress allowlist', "high", 'network capability has no destination allowlist'),
    Rule("CP004", 'broad credential scope', "medium", "credential scope exceeds the kit's stated need"),
)
RULE_BY_ID = {r.id: r for r in RULES}


SECRET = re.compile(r"(api_key|token|secret|password|credential|private_key)", re.I)


def audit_text(text: str, source: str = "scope.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    kits = data.get("kits", [])
    if not isinstance(kits, list):
        report = build_report([])
        report.errors.append("kits must be a JSON array")
        return report
    findings = []
    for idx, k in enumerate(kits, 1):
        if not isinstance(k, dict):
            continue
        creds = k.get("creds", [])
        creds = creds if isinstance(creds, list) else []
        has_secret = any(SECRET.search(str(c)) for c in creds)
        egress = str(k.get("egress", "none")).lower()
        allow = k.get("egress_allowlist", [])
        allow = allow if isinstance(allow, list) else []
        reaches = egress == "any" or (egress not in ("none", "") and not allow)
        if has_secret and reaches:
            findings.append(make(RULE_BY_ID, source, idx, "CP001", f"{k.get('name')}: creds={creds} egress={egress}"))
        if has_secret and k.get("agent_readable_config"):
            findings.append(make(RULE_BY_ID, source, idx, "CP002", f"{k.get('name')}: credential in agent-readable config"))
        if egress == "any" and not allow:
            findings.append(make(RULE_BY_ID, source, idx, "CP003", f"{k.get('name')}: egress=any allowlist=[]"))
        need = str(k.get("declared_need", "")).lower()
        if has_secret and need and not SECRET.search(need):
            findings.append(make(RULE_BY_ID, source, idx, "CP004", f"{k.get('name')}: need={need} creds={creds}"))
    return build_report(findings, scanned=len(kits))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
