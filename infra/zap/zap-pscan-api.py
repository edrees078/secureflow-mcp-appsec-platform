"""
SecureFlow — ZAP 2.17.1 Local Management API Queue & Execution Verifier

Provides two isolated, non-public functions inside the ZAP container:
1. Hook mode (`zap-baseline.py --hook /zap/plan/zap-pscan-api.py`):
   Queries `zap.pscan.records_to_scan`, `zap.pscan.current_tasks`, and core URL/message
   counts on `zap_pre_shutdown`, draining (never clearing) the passive queue and writing
   a sanitized JSON status record to `/zap/wrk/$ZAP_QUEUE_STATUS_FILE`.
2. Automation Framework runner mode (`--run-af-plan <plan.yaml> --evidence-out <out.json>`):
   Starts local `zap-x.sh -daemon` bound to `127.0.0.1` with a CSPRNG API key, executes
   the Automation Framework plan via `zap.automation.run_plan`, waits for `records_to_scan`
   and `current_tasks` to reach 0 on two consecutive polls (without calling `clear_queue`),
   extracts sanitized HTTP wire execution records (`method`, `origin`, `path`, `statusCode`,
   and allowlisted JSON-RPC operation tags for `/mcp`) from `zap.core.messages()`, and shuts
   down the daemon cleanly.
"""

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from urllib.parse import urlparse

import zapv2


def _safe_int(val, default=-1):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _wait_for_pscan_drain(zap, max_wait_secs=120):
    started = time.monotonic()
    consecutive_zero = 0
    records = _safe_int(zap.pscan.records_to_scan, -1)
    tasks_raw = zap.pscan.current_tasks or []
    tasks = len(tasks_raw) if isinstance(tasks_raw, list) else 0
    max_observed_queue = max(records, 0)

    while time.monotonic() - started < max_wait_secs:
        records = _safe_int(zap.pscan.records_to_scan, -1)
        tasks_raw = zap.pscan.current_tasks or []
        tasks = len(tasks_raw) if isinstance(tasks_raw, list) else 0
        if records > max_observed_queue:
            max_observed_queue = records
        if records == 0 and tasks == 0:
            consecutive_zero += 1
            if consecutive_zero >= 2:
                return {
                    "source": "zap_local_management_api",
                    "recordsToScanFinal": 0,
                    "activeTasksFinal": 0,
                    "maxObservedQueueDepth": max_observed_queue,
                    "timedOut": False,
                    "drainWaitSeconds": round(time.monotonic() - started, 2),
                }
        else:
            consecutive_zero = 0
        time.sleep(0.5)

    return {
        "source": "zap_local_management_api",
        "recordsToScanFinal": records,
        "activeTasksFinal": tasks,
        "maxObservedQueueDepth": max_observed_queue,
        "timedOut": True,
        "drainWaitSeconds": round(time.monotonic() - started, 2),
    }


def _atomic_write_json(path, payload):
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def zap_pre_shutdown(zap):
    """Official zap-baseline.py hook executed prior to ZAP shutdown."""
    out_name = os.environ.get("ZAP_QUEUE_STATUS_FILE", "").strip()
    if not out_name:
        return
    drain = _wait_for_pscan_drain(zap, max_wait_secs=60)
    try:
        urls_observed = len(zap.core.urls() or [])
    except Exception:
        urls_observed = 0
    try:
        msgs_observed = _safe_int(zap.core.number_of_messages(), 0)
    except Exception:
        msgs_observed = 0
    payload = {
        **drain,
        "urlsObserved": urls_observed,
        "messagesObserved": msgs_observed,
    }
    _atomic_write_json(os.path.join("/zap/wrk", os.path.basename(out_name)), payload)


def _extract_allowlisted_mcp_tag(req_body):
    if not req_body:
        return None
    try:
        parsed = json.loads(req_body)
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None
    method = parsed.get("method")
    if method == "initialize":
        return "initialize"
    if method == "tools/list":
        return "tools/list"
    if method == "tools/call":
        params = parsed.get("params") or {}
        if not isinstance(params, dict):
            return None
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        if tool_name == "list_my_findings":
            return "tools/call:list_my_findings"
        if tool_name == "get_finding_details" and isinstance(args, dict):
            fid = str(args.get("findingId", ""))
            if fid.endswith("3301"):
                return "tools/call:get_finding_details:alpha"
            if fid.endswith("3302"):
                return "tools/call:get_finding_details:beta"
            return "tools/call:get_finding_details"
        if tool_name == "get_remediation_summary" and isinstance(args, dict):
            fid = str(args.get("findingId", ""))
            if fid.endswith("3301"):
                return "tools/call:get_remediation_summary:alpha"
            return "tools/call:get_remediation_summary"
    return None


def _collect_sanitized_messages(zap):
    records = []
    start = 0
    page_size = 100
    while True:
        batch = zap.core.messages(start=str(start), count=str(page_size)) or []
        if not batch:
            break
        for msg in batch:
            req_hdr = str(msg.get("requestHeader", ""))
            res_hdr = str(msg.get("responseHeader", ""))
            req_first = req_hdr.splitlines()[0] if req_hdr else ""
            res_first = res_hdr.splitlines()[0] if res_hdr else ""

            req_parts = req_first.split(" ")
            method = req_parts[0] if len(req_parts) >= 2 else ""
            raw_url = req_parts[1] if len(req_parts) >= 2 else ""
            status_parts = res_first.split(" ")
            status_code = _safe_int(status_parts[1], 0) if len(status_parts) >= 2 else 0
            if status_code <= 0:
                continue

            parsed_url = urlparse(raw_url)
            origin = f"{parsed_url.scheme}://{parsed_url.netloc}" if parsed_url.scheme and parsed_url.netloc else ""
            if not origin:
                for hdr_line in req_hdr.splitlines()[1:]:
                    if hdr_line.lower().startswith("host:"):
                        host_val = hdr_line.split(":", 1)[1].strip()
                        if host_val:
                            origin = f"http://{host_val}"
                        break
            clean_path = parsed_url.path or "/"
            item = {
                "id": str(msg.get("id", "")),
                "method": method,
                "origin": origin,
                "path": clean_path,
                "url": f"{origin}{clean_path}",
                "statusCode": status_code,
            }
            if clean_path == "/mcp" and method == "POST":
                tag = _extract_allowlisted_mcp_tag(msg.get("requestBody", ""))
                if tag:
                    item["operationTag"] = tag
            records.append(item)

        if len(batch) < page_size:
            break
        start += page_size
    return records


def run_af_plan_with_queue_evidence(plan_path, evidence_out):
    api_key = secrets.token_hex(16)
    port = 18090
    proc = subprocess.Popen(
        [
            "/zap/zap-x.sh",
            "-daemon",
            "-host",
            "127.0.0.1",
            "-port",
            str(port),
            "-config",
            "database.recoverylog=false",
            "-config",
            f"api.key={api_key}",
            "-config",
            r"api.addrs.addr.name=(127\.0\.0\.1|localhost|zap)",
            "-config",
            "api.addrs.addr.regex=true",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    zap = zapv2.ZAPv2(
        apikey=api_key,
        proxies={
            "http": f"http://127.0.0.1:{port}",
            "https": f"http://127.0.0.1:{port}",
        },
    )

    try:
        version = None
        for _ in range(90):
            try:
                version = zap.core.version
                if version:
                    break
            except Exception:
                time.sleep(1)
        if not version:
            raise RuntimeError("ZAP daemon failed to start within 90s.")

        plan_id = zap.automation.run_plan(plan_path)
        progress = {}
        started = time.monotonic()
        while time.monotonic() - started < 180:
            progress = zap.automation.plan_progress(plan_id) or {}
            if progress.get("finished"):
                break
            time.sleep(1)

        if not progress.get("finished"):
            raise RuntimeError("Automation Framework plan did not finish within 180s.")

        drain = _wait_for_pscan_drain(zap, max_wait_secs=120)
        urls_observed = len(zap.core.urls() or [])
        executed_requests = _collect_sanitized_messages(zap)

        plan_errors = [str(e) for e in (progress.get("error") or [])]
        plan_warnings = [str(w) for w in (progress.get("warn") or [])]

        summary_file = "/zap/wrk/zap-af-passive-summary.json"
        af_summary = {"fail": 0, "warn": 0, "pass": 0}
        if os.path.isfile(summary_file):
            with open(summary_file, "r", encoding="utf-8") as fh:
                af_summary = json.load(fh)

        if plan_errors or drain["timedOut"] or _safe_int(af_summary.get("fail"), 0) > 0:
            exit_code = 1
        elif _safe_int(af_summary.get("warn"), 0) > 0:
            exit_code = 2
        else:
            exit_code = 0

        evidence = {
            "zapVersion": version,
            "exitCode": exit_code,
            "planErrors": plan_errors,
            "planWarnings": plan_warnings,
            "passiveQueue": {
                **drain,
                "urlsObserved": urls_observed,
                "messagesObserved": len(executed_requests),
            },
            "executedRequests": executed_requests,
        }
        _atomic_write_json(evidence_out, evidence)
        print(
            json.dumps(
                {
                    "status": "ok",
                    "exitCode": exit_code,
                    "messagesObserved": len(executed_requests),
                    "recordsToScanFinal": drain["recordsToScanFinal"],
                    "timedOut": drain["timedOut"],
                }
            )
        )
        return exit_code
    finally:
        try:
            zap.core.shutdown()
        except Exception:
            pass
        try:
            proc.wait(timeout=20)
        except Exception:
            proc.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-af-plan", required=True)
    parser.add_argument("--evidence-out", required=True)
    args = parser.parse_args()
    sys.exit(run_af_plan_with_queue_evidence(args.run_af_plan, args.evidence_out))


if __name__ == "__main__":
    main()
