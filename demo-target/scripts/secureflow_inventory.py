#!/usr/bin/env python3
"""Technology inventory: which languages, package ecosystems and infrastructure files a project contains.

Stdlib only. Used by secureflow_scan.py to pick applicable scanners and sent with the report so the server
can (a) show what was analysed and (b) judge which required scanners really apply to this project.
Never reads file contents beyond counting lines; never stores paths of secrets.
"""
import os

LANGUAGES = {
    "Python": (".py", ".pyw"), "JavaScript": (".js", ".jsx", ".mjs", ".cjs"), "TypeScript": (".ts", ".tsx"),
    "Java": (".java",), "Kotlin": (".kt", ".kts"), "Go": (".go",), "PHP": (".php",), "Ruby": (".rb",),
    "C#": (".cs",), "C/C++": (".c", ".h", ".cpp", ".cc", ".hpp"), "Rust": (".rs",), "Swift": (".swift",),
    "Shell": (".sh", ".bash"), "Terraform": (".tf",), "SQL": (".sql",), "HTML/CSS": (".html", ".htm", ".css"),
}
EXT = {e: lang for lang, exts in LANGUAGES.items() for e in exts}
MANIFESTS = {
    "requirements.txt": "PyPI", "pyproject.toml": "PyPI", "Pipfile": "PyPI", "poetry.lock": "PyPI",
    "package.json": "npm", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "pom.xml": "Maven", "build.gradle": "Gradle", "build.gradle.kts": "Gradle",
    "go.mod": "Go modules", "go.sum": "Go modules", "Cargo.toml": "crates.io", "Cargo.lock": "crates.io",
    "composer.json": "Packagist", "composer.lock": "Packagist", "Gemfile": "RubyGems", "Gemfile.lock": "RubyGems",
    "packages.config": "NuGet", "Dockerfile": "Docker", "docker-compose.yml": "Docker", "docker-compose.yaml": "Docker",
}
SKIP = {"node_modules", ".venv", "venv", "env", ".git", ".secureflow", "__pycache__", ".tox", "site-packages", "dist", "build", "vendor", "target"}
MAX_FILES = 200_000


def scan(root, excludes=()):
    skip = SKIP | set(excludes)
    langs, manifests, ecosystems, total = {}, [], set(), 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            total += 1
            if total > MAX_FILES:
                break
            rel = os.path.relpath(os.path.join(base, f), root)
            lang = EXT.get(os.path.splitext(f)[1].lower())
            if lang:
                e = langs.setdefault(lang, {"files": 0, "lines": 0})
                e["files"] += 1
                try:
                    with open(os.path.join(base, f), "rb") as fh:
                        e["lines"] += sum(1 for _ in fh)
                except OSError:
                    pass
            eco = MANIFESTS.get(f) or ("NuGet" if f.endswith(".csproj") else None) or ("GitHub Actions" if base.replace("\\", "/").endswith(".github/workflows") and f.endswith((".yml", ".yaml")) else None)
            if eco:
                ecosystems.add(eco)
                if len(manifests) < 50:
                    manifests.append(rel.replace("\\", "/")[:200])
    ordered = dict(sorted(langs.items(), key=lambda kv: -kv[1]["lines"]))
    return {"languages": ordered, "ecosystems": sorted(ecosystems), "manifests": manifests, "total_files": total}


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(scan(sys.argv[1] if len(sys.argv) > 1 else "."), indent=2))
