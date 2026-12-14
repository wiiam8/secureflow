#!/usr/bin/env python3
"""SecureFlow IaC analyzer: native checks for Dockerfiles, docker-compose files and GitHub Actions workflows.

Pure standard library, so it runs on any CI runner with no install. It runs IN CI (like every scanner),
never on the SecureFlow backend, and writes a JSON report that the `secureflow-iac` adapter understands.

SECURITY: detected secret VALUES are never copied into the report. Findings name the variable
(e.g. "DB_PASSWORD") and the location only.

Usage:
    python secureflow_iac.py --root . --output secureflow-iac.json [--exclude dir ...]
Exit code is always 0 when the analysis itself succeeded (the decision belongs to the policy engine).
"""
import argparse
import datetime as dt
import json
import os
import re
import sys

TOOL = "secureflow-iac"
VERSION = "1.0.0"
DEFAULT_EXCLUDES = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".secureflow", ".tox", "dist", "build", "site-packages"}
SECRET_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)")
SHA40 = re.compile(r"^[0-9a-f]{40}$")

# End-of-life dates (YYYY-MM-DD). Checked against today's date at scan time.
PY_EOL = {"2.7": "2020-01-01", "3.5": "2020-09-30", "3.6": "2021-12-23", "3.7": "2023-06-27", "3.8": "2024-10-07",
          "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31", "3.12": "2028-10-31"}
DEBIAN_EOL = {"jessie": "2020-06-30", "stretch": "2022-06-30", "buster": "2024-06-30", "bullseye": "2026-08-31"}
UBUNTU_EOL = {"14.04": "2019-04-25", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31"}
NODE_EOL = {"12": "2022-04-30", "14": "2023-04-30", "16": "2023-09-11", "18": "2025-04-30"}


class Scan:
    def __init__(self, today: dt.date):
        self.today = today
        self.findings: list[dict] = []
        self.files: list[dict] = []
        self._seen: set = set()

    def add(self, rule, title, severity, path, line, description, remediation, key, confidence="HIGH", cwe=None):
        ident = (rule, path, key, line)
        if ident in self._seen:
            return
        self._seen.add(ident)
        self.findings.append({
            "rule_id": rule, "title": title, "severity": severity, "confidence": confidence, "file": path,
            "line": line, "description": description, "remediation": remediation, "key": key, "cwe": cwe,
        })


def eol(date_str: str, today: dt.date) -> bool:
    return dt.date.fromisoformat(date_str) < today


# ----------------------------------------------------------------------------- Dockerfile
def logical_lines(text: str):
    """Yield (line_number, instruction_text) joining backslash continuations; comments dropped."""
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = n
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        yield start, buf
        buf = ""
    if buf:
        yield start, buf


def check_image_eol(scan: Scan, path: str, line: int, image: str):
    low = image.lower()
    m = re.match(r"^(?:[\w.\-/:]*/)?python:(\d+\.\d+)", low)
    if m and m.group(1) in PY_EOL and eol(PY_EOL[m.group(1)], scan.today):
        scan.add("DKR011", f"End-of-life Python in base image ({image})", "High", path, line,
                 f"Python {m.group(1)} reached end of life on {PY_EOL[m.group(1)]}: it no longer receives security fixes.",
                 "Move to a supported Python release (e.g. python:3.12-slim).", f"{image}:python", cwe="CWE-1104")
    for name, date in DEBIAN_EOL.items():
        if re.search(rf"(^|[-:/]){name}($|[-.])", low) and eol(date, scan.today):
            scan.add("DKR011", f"End-of-life Debian release in base image ({image})", "High", path, line,
                     f"Debian '{name}' reached end of life on {date}: no more security updates for OS packages.",
                     "Use a current Debian release (bookworm or newer).", f"{image}:debian-{name}", cwe="CWE-1104")
    m = re.match(r"^(?:[\w.\-/:]*/)?ubuntu:(\d+\.\d+)", low)
    if m and m.group(1) in UBUNTU_EOL and eol(UBUNTU_EOL[m.group(1)], scan.today):
        scan.add("DKR011", f"End-of-life Ubuntu release in base image ({image})", "High", path, line,
                 f"Ubuntu {m.group(1)} reached end of standard support on {UBUNTU_EOL[m.group(1)]}.",
                 "Use a supported Ubuntu LTS release.", f"{image}:ubuntu", cwe="CWE-1104")
    m = re.match(r"^(?:[\w.\-/:]*/)?node:(\d+)", low)
    if m and m.group(1) in NODE_EOL and eol(NODE_EOL[m.group(1)], scan.today):
        scan.add("DKR011", f"End-of-life Node.js in base image ({image})", "High", path, line,
                 f"Node.js {m.group(1)} reached end of life on {NODE_EOL[m.group(1)]}.",
                 "Use a current LTS release of Node.js.", f"{image}:node", cwe="CWE-1104")


def analyze_dockerfile(scan: Scan, path: str, text: str, has_dockerignore: bool):
    stages: set[str] = set()
    last_from_line, last_user, has_healthcheck, copies_all = 1, None, False, None
    saw_from = False
    for line, instr in logical_lines(text):
        parts = instr.split(None, 1)
        op, rest = parts[0].upper(), (parts[1] if len(parts) > 1 else "")
        if op == "FROM":
            saw_from = True
            last_from_line, last_user = line, None
            toks = [t for t in rest.split() if not t.startswith("--")]
            image = toks[0] if toks else ""
            if len(toks) >= 3 and toks[1].upper() == "AS":
                stages.add(toks[2].lower())
            if image and image.lower() != "scratch" and image.lower() not in stages and "$" not in image:
                if "@sha256:" not in image:
                    tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else ""
                    if not tag or tag == "latest":
                        scan.add("DKR002", f"Base image is not pinned to a version ({image})", "Medium", path, line,
                                 "Without a specific tag the build is not reproducible and can silently pull a vulnerable or "
                                 "compromised image.", "Pin an explicit version tag, ideally with a digest (image:1.2.3@sha256:...).",
                                 image, cwe="CWE-1357")
                check_image_eol(scan, path, line, image)
        elif op == "USER":
            last_user = rest.split()[0] if rest.split() else ""
        elif op == "HEALTHCHECK" and not rest.upper().startswith("NONE"):
            has_healthcheck = True
        elif op in ("ENV", "ARG"):
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S+)", rest)
            if not pairs:
                m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s+(\S.*)$", rest)
                pairs = [(m.group(1), m.group(2))] if m else []
            for name, value in pairs:
                v = value.strip("\"'")
                if SECRET_NAME.search(name) and v and not v.startswith("$"):
                    scan.add("DKR005", f"Possible hardcoded secret in {op} {name}", "High", path, line,
                             f"{op} {name} is set to a literal value inside the image build. It is stored in the image "
                             "layers and visible to anyone who can pull the image. (The value is not shown here.)",
                             "Pass secrets at runtime (environment, orchestrator secret) or use BuildKit secret mounts.",
                             f"{op}:{name}", cwe="CWE-798")
        elif op == "ADD":
            src = (rest.split() or [""])[0]
            if re.match(r"https?://", src):
                scan.add("DKR003", "ADD downloads a remote file without verification", "Medium", path, line,
                         "ADD with a URL fetches content at build time with no integrity check.",
                         "Use curl/wget with a checksum verification step, or COPY a vendored file.", f"ADD:{src[:80]}", cwe="CWE-494")
            elif not re.search(r"\.(tar|tgz|tar\.gz|tar\.bz2|tar\.xz)$", src):
                scan.add("DKR003", "ADD used where COPY is enough", "Low", path, line,
                         "ADD has implicit behaviours (remote fetch, archive extraction). COPY is more predictable.",
                         "Replace ADD with COPY.", f"ADD:{src[:80]}", confidence="MEDIUM", cwe="CWE-829")
        elif op == "EXPOSE" and re.search(r"(^|\s)22(/tcp)?(\s|$)", rest):
            scan.add("DKR009", "SSH port 22 exposed", "Medium", path, line,
                     "Exposing SSH in a container usually means a long-lived, hard-to-audit access path.",
                     "Remove sshd from the image; use `docker exec` / orchestrator tooling.", "EXPOSE:22", cwe="CWE-284")
        elif op == "COPY" and re.match(r"^(--\S+\s+)*\.\s+\S+", rest) and "--from" not in rest:
            copies_all = line
        if op == "RUN":
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", rest):
                scan.add("DKR004", "Remote script piped into a shell during build", "Medium", path, line,
                         "Executing downloaded code without verification lets a compromised host run code in your image.",
                         "Download, verify a checksum or signature, then execute.", f"RUN-pipe:{line}", cwe="CWE-494")
            if re.search(r"chmod\s+(-R\s+)?0?777\b", rest):
                scan.add("DKR012", "World-writable permissions (chmod 777)", "Medium", path, line,
                         "Any process in the container can modify these files.", "Grant the minimum (e.g. 755 or 644) to a dedicated user.",
                         f"chmod777:{line}", cwe="CWE-732")
            if re.search(r"(^|[\s;&|])sudo\s", rest):
                scan.add("DKR013", "sudo used in a Dockerfile", "Low", path, line,
                         "Builds already run as root, and sudo in the final image widens privilege escalation.",
                         "Drop sudo; switch USER explicitly where needed.", f"sudo:{line}", confidence="MEDIUM", cwe="CWE-250")
            if re.search(r"pip3?\s+install[^\n]*--trusted-host", rest):
                scan.add("DKR010", "pip configured to trust a host without TLS verification", "Medium", path, line,
                         "--trusted-host disables certificate verification for that index.", "Remove --trusted-host and fix the TLS setup.",
                         f"trusted-host:{line}", cwe="CWE-295")
    if not saw_from:
        return
    if last_user is None or last_user.split(":")[0].lower() in ("root", "0"):
        scan.add("DKR001", "Container runs as root", "Medium", path, last_from_line,
                 "No non-root USER is set for the final stage: a compromise of the app gives root inside the container.",
                 "Add a dedicated user (e.g. `RUN useradd -r app` then `USER app`).", "final-stage-root", cwe="CWE-250")
    if not has_healthcheck:
        scan.add("DKR007", "No HEALTHCHECK defined", "Info", path, last_from_line,
                 "Without a health check the orchestrator cannot detect a hung container.",
                 "Add a HEALTHCHECK instruction for the service.", "no-healthcheck", confidence="MEDIUM")
    if copies_all and not has_dockerignore:
        scan.add("DKR014", "COPY of the whole context without a .dockerignore", "Low", path, copies_all,
                 "Without .dockerignore, `.git`, `.env`, local keys and caches can end up inside the image.",
                 "Add a .dockerignore excluding .git, .env, virtualenvs and test data.", "no-dockerignore", cwe="CWE-538")


# ----------------------------------------------------------------------------- docker-compose
DB_IMAGES = re.compile(r"(postgres|mysql|mariadb|mongo|redis|elasticsearch|memcached)", re.I)


def indent_of(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def analyze_compose(scan: Scan, path: str, text: str):
    lines = text.splitlines()
    service, service_indent, image = None, 0, ""
    in_ports = False
    for n, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        ind = indent_of(raw)
        m = re.match(r"^([A-Za-z0-9_.\-]+):\s*$", s)
        if m and ind == 2:
            service, service_indent, image, in_ports = m.group(1), ind, "", False
            continue
        if service is None:
            continue
        if ind <= service_indent and not s.startswith("-"):
            service = None
            continue
        key = f"{service}"
        if re.match(r"^privileged:\s*true\b", s):
            scan.add("DKR101", f"Service '{service}' runs privileged", "High", path, n,
                     "A privileged container has almost the same access as the host.",
                     "Remove `privileged: true`; add only the specific capabilities needed.", f"{key}:privileged", cwe="CWE-250")
        if re.match(r"^(network_mode|pid|ipc):\s*[\"']?host", s):
            scan.add("DKR102", f"Service '{service}' shares a host namespace ({s.split(':')[0]}: host)", "Medium", path, n,
                     "Sharing the host network/PID/IPC namespace removes container isolation.", "Use the default bridge network and publish only needed ports.",
                     f"{key}:{s.split(':')[0]}-host", cwe="CWE-653")
        if "docker.sock" in s:
            scan.add("DKR103", f"Service '{service}' mounts the Docker socket", "High", path, n,
                     "Access to /var/run/docker.sock is equivalent to root on the host.",
                     "Avoid mounting the socket; use a socket proxy with a restricted API if unavoidable.", f"{key}:docker-sock", cwe="CWE-250")
        if re.search(r"\b(SYS_ADMIN|ALL)\b", s) and (s.startswith("-") or "cap_add" in s) and "cap_" in "".join(lines[max(0, n - 4):n]):
            scan.add("DKR104", f"Service '{service}' adds dangerous Linux capabilities", "High", path, n,
                     "SYS_ADMIN / ALL capabilities greatly weaken container isolation.", "Add only the minimal capabilities required.",
                     f"{key}:cap-add", cwe="CWE-250")
        if re.search(r"(seccomp|apparmor)[:=]\s*unconfined", s):
            scan.add("DKR105", f"Service '{service}' disables a security profile", "High", path, n,
                     "Running unconfined removes syscall/LSM filtering.", "Keep the default seccomp/AppArmor profile.", f"{key}:unconfined", cwe="CWE-693")
        m = re.match(r"^image:\s*[\"']?([^\s\"'#]+)", s)
        if m:
            image = m.group(1)
            if "$" not in image and "@sha256:" not in image:
                tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else ""
                if not tag or tag == "latest":
                    scan.add("DKR106", f"Service '{service}' uses an unpinned image ({image})", "Low", path, n,
                             "An unpinned image changes without notice.", "Pin a version tag or digest.", f"{key}:{image}", cwe="CWE-1357")
            check_image_eol(scan, path, n, image)
        if re.match(r"^ports:\s*$", s):
            in_ports = True
            continue
        if in_ports and s.startswith("-"):
            m = re.match(r"^-\s*[\"']?(\d{2,5}):(\d{2,5})", s)
            if m and DB_IMAGES.search(image or service):
                scan.add("DKR108", f"Database port {m.group(1)} of '{service}' is published on all interfaces", "Medium", path, n,
                         "The port is reachable from any network the host is on.", "Bind to localhost (127.0.0.1:port:port) or remove the mapping.",
                         f"{key}:port{m.group(1)}", confidence="MEDIUM", cwe="CWE-668")
        elif in_ports and not s.startswith("-"):
            in_ports = False
        m = re.match(r"^(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.*)$", s)
        if m and SECRET_NAME.search(m.group(1)):
            val = m.group(2).strip().strip("\"'")
            if val and not val.startswith("$") and not re.match(r"^(secrets?|file|/run/secrets)", val, re.I) and m.group(1).upper() not in ("PASSWORD_FILE",) \
                    and not m.group(1).lower().endswith("_file"):
                scan.add("DKR107", f"Possible hardcoded secret in service '{service}' ({m.group(1)})", "High", path, n,
                         f"{m.group(1)} is set to a literal value in the compose file. (The value is not shown here.)",
                         "Reference an environment variable (${VAR}) from an untracked .env, or use Docker secrets.",
                         f"{key}:{m.group(1)}", cwe="CWE-798")


# ----------------------------------------------------------------------------- GitHub Actions
INJECTION = re.compile(r"\$\{\{\s*(github\.head_ref|github\.event\.(?:[\w\[\]*]+\.)*(?:title|body|message|label|email|ref|head_ref|name|default_branch)|"
                       r"github\.event\.pull_request\.head\.(?:ref|label))\s*\}\}")


def analyze_workflow(scan: Scan, path: str, text: str):
    lines = text.splitlines()
    top_perm = any(re.match(r"^permissions:", l) for l in lines)
    job_names, job_perm = [], 0
    in_jobs = False
    pr_target = bool(re.search(r"^\s*(-\s*)?pull_request_target\b|^\s*pull_request_target:", text, re.M))
    pr_trigger = pr_target or bool(re.search(r"^\s*(-\s*)?pull_request\b", text, re.M))
    jobs_line = next((i for i, l in enumerate(lines, 1) if re.match(r"^jobs:\s*$", l)), 1)
    if pr_target:
        dangerous = bool(re.search(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref", text))
        ln = next(i for i, l in enumerate(lines, 1) if "pull_request_target" in l)
        scan.add("GHA004", "Workflow uses pull_request_target" + (" and checks out PR code" if dangerous else ""),
                 "High" if dangerous else "Medium", path, ln,
                 "pull_request_target runs with repository secrets and a write token. Combined with untrusted PR code it allows "
                 "secret theft (\"pwn request\").", "Use pull_request; if pull_request_target is required, never check out or execute PR code.",
                 "pull_request_target", cwe="CWE-829")
    i = 0
    while i < len(lines):
        raw = lines[i]
        n = i + 1
        s = raw.strip()
        ind = indent_of(raw)
        if re.match(r"^jobs:\s*$", raw):
            in_jobs = True
        elif in_jobs and ind == 2 and re.match(r"^[A-Za-z0-9_\-]+:\s*$", s):
            job_names.append(s[:-1])
        if in_jobs and ind == 4 and s.startswith("permissions:"):
            job_perm += 1
        if re.match(r"^\s*permissions:\s*write-all\b", raw):
            scan.add("GHA003", "Workflow grants write-all permissions", "High", path, n,
                     "The GITHUB_TOKEN gets write access to every scope.", "Declare the minimum per job (e.g. contents: read).",
                     f"write-all:{n}", cwe="CWE-250")
        m = re.match(r"^\s*-?\s*uses:\s*([^@\s#]+)@([^\s#]+)", raw)
        if m and not m.group(1).startswith(("./", "docker://")):
            action, ref = m.group(1), m.group(2)
            if not SHA40.match(ref):
                official = action.startswith(("actions/", "github/"))
                scan.add("GHA001", f"Action {action}@{ref} is not pinned to a commit SHA", "Low" if official else "Medium", path, n,
                         "Tags and branches are mutable: a compromised or re-tagged action runs with your secrets.",
                         "Pin the full 40-character commit SHA (keep the tag in a comment) and let Dependabot update it.",
                         f"{action}@{ref}", confidence="MEDIUM" if official else "HIGH", cwe="CWE-829")
            if action.startswith("actions/checkout"):
                step_ind = indent_of(raw) - (2 if s.startswith("-") else 0)
                j, persist = i + 1, False
                while j < len(lines) and (not lines[j].strip() or indent_of(lines[j]) > step_ind):
                    if re.search(r"persist-credentials:\s*false", lines[j]):
                        persist = True
                    j += 1
                if not persist:
                    scan.add("GHA012", "actions/checkout keeps the token in .git/config", "Low", path, n,
                             "Later steps (or compromised dependencies) can read the persisted GITHUB_TOKEN.",
                             "Set `persist-credentials: false` unless the job pushes with that token.", f"checkout:{n}",
                             confidence="MEDIUM", cwe="CWE-522")
        if re.match(r"^\s*runs-on:.*self-hosted", raw):
            scan.add("GHA009", "Job runs on a self-hosted runner", "Medium" if pr_trigger else "Low", path, n,
                     "Self-hosted runners persist between jobs; untrusted PR code can leave a backdoor.",
                     "Use ephemeral runners and never run fork PRs on them.", f"self-hosted:{n}", confidence="MEDIUM", cwe="CWE-668")
        if "ACTIONS_ALLOW_UNSECURE_COMMANDS" in raw:
            scan.add("GHA010", "Unsecure workflow commands re-enabled", "High", path, n,
                     "ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env/add-path, a known injection vector.",
                     "Remove it and use the GITHUB_ENV / GITHUB_PATH files.", f"unsecure:{n}", cwe="CWE-94")
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):\s*(\S.*)$", raw)
        if m and SECRET_NAME.search(m.group(1)) and m.group(1).isupper():
            val = m.group(2).strip().strip("\"'")
            if val and "${{" not in val and not val.startswith("$"):
                scan.add("GHA011", f"Possible hardcoded secret in workflow variable {m.group(1)}", "High", path, n,
                         f"{m.group(1)} has a literal value in the workflow file. (The value is not shown here.)",
                         "Store it as an encrypted secret and reference ${{ secrets.NAME }}.", f"{m.group(1)}", cwe="CWE-798")
        m = re.match(r"^(\s*)-?\s*run:\s*(.*)$", raw)
        if m:
            body, base = [], len(m.group(1))
            first = m.group(2).strip()
            if first and first not in ("|", ">", "|-", ">-", "|+", ">+"):
                body.append((n, first))
            else:
                j = i + 1
                while j < len(lines) and (not lines[j].strip() or indent_of(lines[j]) > base):
                    body.append((j + 1, lines[j]))
                    j += 1
            for ln, t in body:
                if INJECTION.search(t):
                    scan.add("GHA005", "Untrusted GitHub context used inside a run script (script injection)", "High", path, ln,
                             "Expressions like github.head_ref or PR/issue titles are attacker-controlled and are pasted into the shell script.",
                             "Pass the value through an environment variable (env: X: ${{ ... }}) and use \"$X\" in the script.",
                             f"inject:{INJECTION.search(t).group(1)}", cwe="CWE-94")
                if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", t):
                    scan.add("GHA006", "Remote script piped into a shell in a workflow step", "Medium", path, ln,
                             "Downloaded code runs with the job's permissions and secrets.", "Download, verify checksum/signature, then run.",
                             f"pipe-sh:{ln}", cwe="CWE-494")
                if re.search(r"\b(echo|printf)\b[^\n]*\$\{\{\s*secrets\.", t):
                    scan.add("GHA007", "Secret echoed in a run step", "High", path, ln,
                             "Printing a secret may expose it in logs (masking is best effort only).",
                             "Do not print secrets; pass them via env to the tool that needs them.", f"echo-secret:{ln}", cwe="CWE-532")
        i += 1
    if jobs_line and not top_perm and job_names and job_perm < len(job_names):
        scan.add("GHA002", "Workflow does not restrict GITHUB_TOKEN permissions", "Medium", path, jobs_line,
                 "Without a `permissions:` block the token gets the repository default, often read/write.",
                 "Add `permissions: contents: read` at top level and widen per job only where needed.", "no-permissions", cwe="CWE-250")


# ----------------------------------------------------------------------------- discovery
def discover(root: str, excludes: set[str]):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in excludes)
        for f in sorted(files):
            full = os.path.join(base, f)
            rel = os.path.relpath(full, root).replace("\\", "/")
            low = f.lower()
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                yield "dockerfile", full, rel
            elif re.match(r"^(docker-)?compose(\.[\w-]+)?\.ya?ml$", low):
                yield "compose", full, rel
            elif rel.startswith(".github/workflows/") and low.endswith((".yml", ".yaml")):
                yield "workflow", full, rel


def run(root: str, excludes: set[str], today: dt.date | None = None) -> dict:
    scan = Scan(today or dt.date.today())
    for kind, full, rel in discover(root, excludes):
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise SystemExit(f"cannot read {rel}: {exc.__class__.__name__}")
        scan.files.append({"path": rel, "kind": kind, "lines": text.count("\n") + 1})
        if kind == "dockerfile":
            analyze_dockerfile(scan, rel, text, os.path.isfile(os.path.join(os.path.dirname(full), ".dockerignore")))
        elif kind == "compose":
            analyze_compose(scan, rel, text)
        else:
            analyze_workflow(scan, rel, text)
    return {"tool": TOOL, "version": VERSION, "scanned_on": scan.today.isoformat(), "files": scan.files,
            "findings": scan.findings}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="SecureFlow IaC analyzer (Dockerfile, compose, GitHub Actions).")
    p.add_argument("--root", default=".")
    p.add_argument("--output", default="secureflow-iac.json")
    p.add_argument("--exclude", action="append", default=[], help="directory name to skip (repeatable)")
    args = p.parse_args(argv)
    if not os.path.isdir(args.root):
        print(f"[secureflow-iac] root not found: {args.root}", file=sys.stderr)
        return 2
    report = run(args.root, DEFAULT_EXCLUDES | set(args.exclude))
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"[secureflow-iac] {len(report['files'])} file(s) analysed, {len(report['findings'])} finding(s) -> {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
