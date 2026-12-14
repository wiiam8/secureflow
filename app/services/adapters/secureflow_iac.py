"""Adapter for SecureFlow's own IaC analyzer (scripts/secureflow_iac.py): Dockerfile, compose, GitHub Actions.

Strict like the others. The analyzer never writes secret values (only variable names), and this adapter
only reads the whitelisted fields below.
"""
from .base import (
    AdapterError,
    AdapterOptions,
    BaseAdapter,
    FingerprintBuilder,
    NormalizedFinding,
    ParseResult,
    as_int,
    clean_text,
    map_severity,
    norm_path,
    require_dict,
    require_keys,
    require_list,
)

SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"}
CONFIDENCE = {"HIGH", "MEDIUM", "LOW"}


class SecureFlowIacAdapter(BaseAdapter):
    scanner = "secureflow-iac"
    category = "config"

    def parse(self, report: object, options: AdapterOptions) -> ParseResult:
        data = require_dict(report, "secureflow-iac")
        if data.get("tool") != "secureflow-iac":
            raise AdapterError("secureflow-iac report: 'tool' must be 'secureflow-iac'")
        items = require_list(data, "findings", "secureflow-iac")
        notes: list[str] = []
        fp = FingerprintBuilder(self.scanner)
        out: list[NormalizedFinding] = []
        for item in items:
            r = require_keys(item, ("rule_id", "title", "severity", "file", "key"), "secureflow-iac", "a finding")
            rule = clean_text(r["rule_id"], 40)
            path = norm_path(r["file"])
            conf = str(r.get("confidence") or "").upper()
            desc = clean_text(r.get("description") or r["title"])
            out.append(
                NormalizedFinding(
                    scanner=self.scanner,
                    category=self.category,
                    rule_id=rule,
                    title=clean_text(r["title"], 300),
                    description=desc,
                    severity=map_severity(r["severity"], SEVERITY, "Medium", notes, "secureflow-iac"),
                    confidence=conf if conf in CONFIDENCE else None,
                    file_path=path,
                    line=as_int(r.get("line")),
                    reference=rule,
                    cwe=clean_text(r.get("cwe") or "", 20) or None,
                    remediation=clean_text(r.get("remediation") or "", 1000) or None,
                    fingerprint=fp.make(rule, path, clean_text(r["key"], 200)),
                )
            )
        return ParseResult(out, notes)
