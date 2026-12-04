#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux 3-SAST rerun on unmodified, complete repository archives.

Runs 3 static analysis baselines on the full public GitHub source tree at each fixed commit:
  1. CodeQL JS (`codeql/javascript-queries@2.5.2:codeql-suites/javascript-security-extended.qls`)
  2. Semgrep CE (`p/default` + `p/security-audit` + `p/owasp-top-ten`)
  3. Bearer CLI (`bearer scan --scanner sast --format json`)

Works identically on GitHub Actions Ubuntu 24.04 or any local Linux server.
Never treats tool/download/parse failures as safe: records explicit execution status per tool.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import tarfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent

SEMGREP_RULE_URLS = [
    ("semgrep_default.yaml", "https://semgrep.dev/c/p/default"),
    ("semgrep_security_audit.yaml", "https://semgrep.dev/c/p/security-audit"),
    ("semgrep_owasp_top_ten.yaml", "https://semgrep.dev/c/p/owasp-top-ten"),
]

# Same anti-leakage comment scrubber used in preprocess_step2_build_splits.py
LEAK_COMMENT_RE = re.compile(
    r"(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|\bIDOR\b|\bBOLA\b|security\s+fix|access\s+control\s+fix)",
    re.IGNORECASE,
)


def scrub_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        if (s.startswith("//") or s.startswith("*") or s.startswith("/*")) and LEAK_COMMENT_RE.search(line):
            out.append("// [REDACTED_COMMENT]")
        else:
            out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def fetch_url(url: str, timeout: int = 30, retries: int = 3) -> bytes:
    # Percent-encode spaces or special chars in path safely while keeping scheme/host/slashes intact
    parts = urllib.parse.urlsplit(url)
    safe_path = urllib.parse.quote(parts.path, safe="/@:+-._~")
    safe_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, safe_path, parts.query, parts.fragment))
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(safe_url, headers={"User-Agent": "ac-static-50-runner/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as ex:
            last_err = ex
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {safe_url}: {last_err}")


def run_cmd(cmd: list[str], timeout: int = 600, ok_codes=(0,)) -> dict:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        elapsed = round(time.monotonic() - t0, 2)
        return {
            "ok": proc.returncode in ok_codes,
            "exit_code": proc.returncode,
            "elapsed_s": elapsed,
            "stderr_tail": (proc.stderr or "")[-600:],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "exit_code": 124, "elapsed_s": timeout, "stderr_tail": "TIMEOUT"}
    except FileNotFoundError as ex:
        return {"ok": False, "exit_code": 127, "elapsed_s": 0.0, "stderr_tail": str(ex)}


def parse_codeql_sarif(sarif_path: Path, src_root: Path) -> dict:
    if not sarif_path.exists():
        return {"parsed": False, "alerts": [], "parse_errors": None}
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    alerts = []
    rule_cwes = {}
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        exts = (run.get("tool") or {}).get("extensions") or []
        for comp in [driver, *exts]:
            for rule in comp.get("rules") or []:
                rid = rule.get("id")
                tags = ((rule.get("properties") or {}).get("tags")) or []
                cwes = sorted({
                    "CWE-" + m.group(1).lstrip("0")
                    for t in tags
                    for m in [re.search(r"cwe-(\d+)", str(t), re.IGNORECASE)]
                    if m
                })
                if rid:
                    rule_cwes[rid] = cwes
        for res in run.get("results") or []:
            rid = res.get("ruleId") or ""
            msg = ((res.get("message") or {}).get("text")) or ""
            level = res.get("level") or "warning"
            locs = res.get("locations") or []
            if not locs:
                alerts.append({"rule_id": rid, "cwes": rule_cwes.get(rid, []), "severity": level, "file": "", "start_line": 0, "end_line": 0, "message": msg[:300]})
                continue
            pl = (locs[0].get("physicalLocation")) or {}
            uri = ((pl.get("artifactLocation")) or {}).get("uri") or ""
            reg = pl.get("region") or {}
            alerts.append({
                "rule_id": rid,
                "cwes": rule_cwes.get(rid, []),
                "severity": level,
                "file": uri.lstrip("/"),
                "start_line": int(reg.get("startLine") or 0),
                "end_line": int(reg.get("endLine") or reg.get("startLine") or 0),
                "message": msg[:300],
            })
    return {"parsed": True, "alerts": alerts}


def parse_semgrep_json(json_path: Path, src_root: Path) -> dict:
    if not json_path.exists():
        return {"parsed": False, "alerts": [], "errors": []}
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    alerts = []
    root_str = str(src_root.resolve()).replace("\\", "/").rstrip("/") + "/"
    for res in doc.get("results") or []:
        path_raw = str(res.get("path") or "").replace("\\", "/")
        rel = path_raw[len(root_str):] if path_raw.startswith(root_str) else path_raw
        extra = res.get("extra") or {}
        meta = extra.get("metadata") or {}
        raw_cwes = meta.get("cwe") or []
        if isinstance(raw_cwes, str):
            raw_cwes = [raw_cwes]
        cwes = sorted({
            "CWE-" + m.group(1).lstrip("0")
            for c in raw_cwes
            for m in [re.search(r"CWE-(\d+)", str(c), re.IGNORECASE)]
            if m
        })
        alerts.append({
            "rule_id": res.get("check_id") or "",
            "cwes": cwes,
            "severity": extra.get("severity") or "",
            "file": rel.lstrip("/"),
            "start_line": int(((res.get("start") or {}).get("line")) or 0),
            "end_line": int(((res.get("end") or {}).get("line")) or 0),
            "message": str(extra.get("message") or "")[:300],
        })
    errors = [{"type": e.get("type"), "message": str(e.get("message") or "")[:200]} for e in (doc.get("errors") or [])]
    return {"parsed": True, "alerts": alerts, "errors_count": len(errors), "errors_sample": errors[:5]}


def parse_bearer_json(json_path: Path, src_root: Path) -> dict:
    if not json_path.exists():
        return {"parsed": False, "alerts": []}
    raw = json_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return {"parsed": False, "alerts": []}
    doc = json.loads(raw)
    alerts = []
    root_str = str(src_root.resolve()).replace("\\", "/").rstrip("/") + "/"
    # Bearer JSON groups findings by severity keys: critical, high, medium, low, warning
    for sev in ("critical", "high", "medium", "low", "warning"):
        items = doc.get(sev)
        if not isinstance(items, list):
            continue
        for f in items:
            fpath = str(f.get("full_filename") or f.get("filename") or "").replace("\\", "/")
            rel = fpath[len(root_str):] if fpath.startswith(root_str) else fpath
            raw_cwes = f.get("cwe_ids") or []
            cwes = sorted({
                "CWE-" + str(c).upper().replace("CWE-", "").lstrip("0")
                for c in raw_cwes if str(c).strip()
            })
            alerts.append({
                "rule_id": f.get("id") or f.get("title") or "",
                "cwes": cwes,
                "severity": sev,
                "file": rel.lstrip("/"),
                "start_line": int(f.get("line_number") or 0),
                "end_line": int(f.get("line_number") or 0),
                "message": str(f.get("title") or f.get("description") or "")[:300],
            })
    return {"parsed": True, "alerts": alerts}


def prepare_snapshot(task: dict, src_dir: Path) -> dict:
    import hashlib
    repo = task["repo"]
    sha = task["commit_sha"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        return {"fetched_count": 0, "error_count": 1, "errors": ["invalid_repo_or_sha"]}
    if src_dir.exists():
        shutil.rmtree(src_dir)
    unpack = src_dir.parent / "unpack"
    archive = src_dir.parent / "source.tar.gz"
    unpack.mkdir(parents=True, exist_ok=True)
    url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ac-fullrepo-runner/1.0"})
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(req, timeout=180) as resp, archive.open("wb") as out:
            while chunk := resp.read(1024 * 1024):
                total += len(chunk)
                if total > 1_500_000_000:
                    raise RuntimeError("archive_exceeds_1.5GB_limit")
                digest.update(chunk)
                out.write(chunk)
        with tarfile.open(archive, mode="r:gz") as tf:
            members = [m for m in tf.getmembers() if m.isfile() or m.isdir()]
            tf.extractall(unpack, members=members, filter="data")
        roots = [p for p in unpack.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise RuntimeError(f"unexpected_archive_roots={len(roots)}")
        roots[0].rename(src_dir)
        missing = [e["rel_path"] for e in task["l1_files"] if not (src_dir / e["rel_path"]).is_file()]
        if missing:
            raise RuntimeError(f"missing_L1_targets={missing[:8]}")
        return {"fetched_count": len(members), "error_count": 0, "errors": [],
                "scope": "unmodified_full_repository", "archive_bytes": total,
                "archive_sha256": digest.hexdigest(), "l1_targets_present": True}
    except Exception as ex:
        return {"fetched_count": 0, "error_count": 1, "errors": [f"{type(ex).__name__}:{str(ex)[:300]}"],
                "scope": "unmodified_full_repository"}
    finally:
        archive.unlink(missing_ok=True)
        shutil.rmtree(unpack, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Run CodeQL JS + Semgrep CE + Bearer CLI on AC-50 shard")
    ap.add_argument("--tasks", type=Path, default=ROOT / "ac50_tasks.json")
    ap.add_argument("--pair-index", type=int, default=None, help="Zero-based pair index 0..49")
    ap.add_argument("--limit", type=int, default=None, help="Optional max snapshots for smoke check")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "static_results")
    ap.add_argument("--work-dir", type=Path, default=ROOT / "work_static")
    args = ap.parse_args()

    tasks = json.loads(args.tasks.read_text(encoding="utf-8"))
    if args.pair_index is not None:
        pair_ids = sorted({t["pair_id"] for t in tasks})
        tasks = [t for t in tasks if t["pair_id"] == pair_ids[args.pair_index]]
    if args.limit is not None:
        tasks = tasks[: args.limit]

    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)

    # Download Semgrep rules once per shard
    rules_dir = args.work_dir / "semgrep_rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    semgrep_configs = []
    for fname, url in SEMGREP_RULE_URLS:
        rp = rules_dir / fname
        if not rp.exists():
            rp.write_bytes(fetch_url(url, timeout=60))
        semgrep_configs += ["--config", str(rp)]

    # Record tool versions
    tool_versions = {}
    for name, cmd in [
        ("codeql", ["codeql", "version", "--format=terse"]),
        ("semgrep", ["semgrep", "--version"]),
        ("bearer", ["bearer", "version"]),
    ]:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            tool_versions[name] = (r.stdout or r.stderr or "").strip().splitlines()[0]
        except Exception as ex:
            tool_versions[name] = f"UNAVAILABLE: {ex}"

    results = []
    tag = f"pair_{args.pair_index:02d}" if args.pair_index is not None else "all"
    out_file = args.out_dir / f"ac50_static_{tag}.json"
    def save_checkpoint():
        payload = {
            "schema": "ac50_fullrepo_static_results_v1",
            "completed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "pair_index": args.pair_index,
            "source_scope": "unmodified_full_repository",
            "tool_versions": tool_versions,
            "codeql_suite": "codeql/javascript-queries@2.5.2:codeql-suites/javascript-security-extended.qls",
            "semgrep_packs": ["p/default", "p/security-audit", "p/owasp-top-ten"],
            "bearer_mode": "bearer scan --scanner sast",
            "snapshots_count": len(results),
            "snapshots": results,
        }
        temp = out_file.with_suffix(".json.tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        temp.replace(out_file)

    for idx, task in enumerate(tasks, 1):
        sid = task["sample_id"]
        print(f"[{idx}/{len(tasks)}] Scanning {sid} ({task['repo']} @ {task['commit_sha'][:8]})...", flush=True)
        snap_work = args.work_dir / sid
        src_dir = snap_work / "src"
        rep_dir = snap_work / "reports"
        rep_dir.mkdir(parents=True, exist_ok=True)

        prep = prepare_snapshot(task, src_dir)
        rec = {
            "sample_id": sid,
            "pair_id": task["pair_id"],
            "pair_role": task["pair_role"],
            "is_vulnerable": task["is_vulnerable"],
            "ghsa_id": task["ghsa_id"],
            "repo": task["repo"],
            "commit_sha": task["commit_sha"],
            "l1_paths": [x["rel_path"] for x in task["l1_files"]],
            "l2_paths": [x["rel_path"] for x in task["l2_files"]],
            "source_prep": prep,
            "tools": {},
        }

        if prep["error_count"] != 0 or prep["fetched_count"] == 0:
            rec["status"] = "source_fetch_failed"
            results.append(rec)
            save_checkpoint()
            shutil.rmtree(snap_work, ignore_errors=True)
            continue

        # 1. Semgrep CE (3 official rulepacks)
        sg_out = rep_dir / "semgrep.json"
        sg_st = run_cmd([
            "semgrep", "scan", str(src_dir),
            "--json", f"--output={sg_out}",
            "--metrics=off", "--disable-version-check", "--no-git-ignore",
            "--jobs=2", "--timeout=15", "--max-target-bytes=1000000",
            *semgrep_configs,
        ], timeout=1800, ok_codes=(0,))
        sg_parsed = parse_semgrep_json(sg_out, src_dir) if sg_st["ok"] else {"parsed": False, "alerts": []}
        rec["tools"]["semgrep"] = {**sg_st, **sg_parsed}

        # 2. CodeQL JS (javascript-security-extended.qls)
        cql_db = snap_work / "codeql-db"
        cql_sarif = rep_dir / "codeql.sarif"
        cql_create = run_cmd([
            "codeql", "database", "create", str(cql_db),
            "--language=javascript", "--build-mode=none",
            f"--source-root={src_dir}", "--threads=2", "--ram=3072", "--overwrite",
        ], timeout=1800, ok_codes=(0,))
        if cql_create["ok"]:
            cql_analyze = run_cmd([
                "codeql", "database", "analyze", str(cql_db),
                "codeql/javascript-queries@2.5.2:codeql-suites/javascript-security-extended.qls",
                "--format=sarifv2.1.0", f"--output={cql_sarif}",
                "--threads=2", "--ram=4096", "--max-disk-cache=1024", "--rerun",
            ], timeout=1800, ok_codes=(0,))
            cql_parsed = parse_codeql_sarif(cql_sarif, src_dir) if cql_analyze["ok"] else {"parsed": False, "alerts": []}
            rec["tools"]["codeql_js"] = {
                "ok": cql_analyze["ok"],
                "create_elapsed_s": cql_create["elapsed_s"],
                "analyze_elapsed_s": cql_analyze["elapsed_s"],
                "exit_code": cql_analyze["exit_code"],
                "stderr_tail": cql_analyze["stderr_tail"],
                **cql_parsed,
            }
        else:
            rec["tools"]["codeql_js"] = {
                "ok": False,
                "stage": "database_create_failed",
                "create_elapsed_s": cql_create["elapsed_s"],
                "exit_code": cql_create["exit_code"],
                "stderr_tail": cql_create["stderr_tail"],
                "parsed": False,
                "alerts": [],
            }

        # 3. Bearer CLI (SAST scanner, exit code 0 = no findings, 1 = findings found)
        br_out = rep_dir / "bearer.json"
        br_st = run_cmd([
            "bearer", "scan", str(src_dir),
            "--scanner", "sast", "--format", "json",
            "--output", str(br_out), "--disable-version-check", "--quiet",
        ], timeout=1800, ok_codes=(0, 1))
        br_parsed = parse_bearer_json(br_out, src_dir) if br_st["ok"] else {"parsed": False, "alerts": []}
        rec["tools"]["bearer"] = {**br_st, **br_parsed}

        rec["status"] = "completed"
        results.append(rec)
        save_checkpoint()
        print(
            f"  -> semgrep(ok={rec['tools']['semgrep']['ok']}, n={len(rec['tools']['semgrep']['alerts'])}) "
            f"codeql(ok={rec['tools']['codeql_js']['ok']}, n={len(rec['tools']['codeql_js']['alerts'])}) "
            f"bearer(ok={rec['tools']['bearer']['ok']}, n={len(rec['tools']['bearer']['alerts'])})",
            flush=True,
        )
        # Clean heavy CodeQL DB per snapshot to keep runner disk small
        shutil.rmtree(snap_work, ignore_errors=True)

    save_checkpoint()
    print(f"Saved {out_file} ({out_file.stat().st_size:,} bytes)", flush=True)


if __name__ == "__main__":
    main()
