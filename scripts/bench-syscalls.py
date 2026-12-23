#!/usr/bin/env python3
"""HR-OPT-04 dedicated strace syscall-count runs for HomeRelay variants.

This script is intentionally separate from bench-ablation.py because strace adds
large overhead; its timings are NOT used for throughput/latency/CPU conclusions.
Server and client are both wrapped with `strace -f -c` for one 1-stream 4 MiB
bidirectional bulk transfer followed by a 3 s idle window.
"""
import argparse
import datetime
import json
import os
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
CLK_TCK = os.sysconf("SC_CLK_TCK")
TEST_PSK_HEX = "0123456789abcdef" * 4


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_status(port, timeout=2.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        data = bytearray()
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    finally:
        s.close()
    text = data.decode("utf-8", errors="replace")
    return json.loads(text.split("\r\n\r\n", 1)[1].strip())


def wait_ready(port, timeout=30.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            st = http_status(port)
            last = st
            if st.get("state") == "READY" and int(st.get("session_generation", 0)) >= 1:
                return st
        except Exception:
            pass
        time.sleep(0.02)
    raise RuntimeError(f"wait READY timeout: {last}")


def write_configs(tmpdir):
    psk_path = os.path.join(tmpdir, "test-psk.hex")
    with open(psk_path, "w", encoding="ascii") as f:
        f.write(TEST_PSK_HEX + "\n")
    os.chmod(psk_path, 0o600)
    tunnel_port = free_port()
    socks_port = free_port()
    client_status_port = free_port()
    server_status_port = free_port()
    server_cfg = os.path.join(tmpdir, "server.toml")
    client_cfg = os.path.join(tmpdir, "client.toml")
    server_text = f'''tunnel_listen = "127.0.0.1:{tunnel_port}"
socks5_listen = "127.0.0.1:{socks_port}"
allow_non_loopback_socks5 = false
psk_file = "{psk_path}"
worker_threads = 2
max_business_streams = 16
relay_buffer_bytes = 8192
yamux_recv_window_cap = 5242880
heartbeat_interval_secs = 15
heartbeat_timeout_secs = 10
handshake_timeout_secs = 5
socks5_timeout_secs = 10
stream_open_timeout_secs = 5
max_unauth_conns = 8
status_listen = "127.0.0.1:{server_status_port}"
log_level = "warn"
'''
    client_text = f'''server_addr = "127.0.0.1:{tunnel_port}"
psk_file = "{psk_path}"
worker_threads = 2
max_business_streams = 16
relay_buffer_bytes = 8192
yamux_recv_window_cap = 5242880
heartbeat_interval_secs = 15
heartbeat_timeout_secs = 10
handshake_timeout_secs = 5
dns_timeout_secs = 3
connect_timeout_secs = 3
max_dns_jobs = 8
led_enabled = false
led_root = "{tmpdir}/no-leds"
allow_private_cidrs = ["127.0.0.1/32"]
status_listen = "127.0.0.1:{client_status_port}"
log_level = "warn"
'''
    with open(server_cfg, "w", encoding="utf-8") as f:
        f.write(server_text)
    with open(client_cfg, "w", encoding="utf-8") as f:
        f.write(client_text)
    return server_cfg, client_cfg, tunnel_port, socks_port, client_status_port, server_status_port, server_text, client_text


def start_proc(argv, log_path, new_session=False):
    logf = open(log_path, "ab", buffering=0)
    p = subprocess.Popen(
        argv,
        stdout=logf,
        stderr=subprocess.STDOUT,
        start_new_session=new_session,
    )
    return p, logf


def find_direct_children(ppid):
    children = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="ascii") as f:
                s = f.read()
            rest = s[s.rfind(")") + 2 :].split()
            p = int(rest[1])
            if p == ppid:
                children.append(pid)
        except Exception:
            pass
    return children


def stop_traced_group(strace_proc, logf, timeout=10.0):
    """SIGTERM the traced homerelay child so strace flushes its -c summary."""
    child_pids = find_direct_children(strace_proc.pid)
    for cpid in child_pids:
        try:
            os.kill(cpid, signal.SIGTERM)
        except OSError:
            pass
    try:
        strace_proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        for cpid in find_direct_children(strace_proc.pid):
            try:
                os.kill(cpid, signal.SIGKILL)
            except OSError:
                pass
        strace_proc.kill()
        try:
            strace_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    if logf:
        try:
            logf.close()
        except OSError:
            pass
    return child_pids


def parse_strace_c(path):
    counts = {}
    total = {"calls": 0, "errors": 0, "seconds": 0.0}
    text = ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return counts, total, ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("%") or stripped.startswith("---"):
            continue
        toks = stripped.split()
        if len(toks) < 5:
            continue
        name = toks[-1]
        try:
            pct = float(toks[0])
            seconds = float(toks[1])
            usecs = toks[2]
            calls = int(toks[3])
            if len(toks) == 5:
                errors = 0
            elif len(toks) >= 6:
                errors = int(toks[4]) if toks[4].isdigit() else 0
            else:
                continue
        except ValueError:
            continue
        if name == "total":
            total = {
                "calls": calls,
                "errors": errors,
                "seconds": seconds,
                "pct": pct,
            }
            continue
        counts[name] = {
            "calls": calls,
            "errors": errors,
            "seconds": seconds,
            "pct": pct,
            "usecs_per_call": usecs,
        }
    return counts, total, text


def combine_counts(a, b):
    out = {}
    for src in (a, b):
        for name, entry in src.items():
            cur = out.setdefault(
                name,
                {"calls": 0, "errors": 0, "seconds": 0.0, "pct": 0.0},
            )
            cur["calls"] += entry["calls"]
            cur["errors"] += entry["errors"]
            cur["seconds"] += entry["seconds"]
    return out


def run_variant(args, name, binary, out_dir, logs_dir):
    tmpdir = tempfile.mkdtemp(prefix=f"hr04-sys-{name}-", dir=out_dir)
    echo_proc = echo_logf = server = server_logf = client = client_logf = None
    trace_server = os.path.join(out_dir, f"bench-syscall-{name}-server.strace")
    trace_client = os.path.join(out_dir, f"bench-syscall-{name}-client.strace")
    raw_path = os.path.join(out_dir, f"bench-syscalls-{name}.json")
    raw = {
        "variant": name,
        "binary": binary,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "fixture": "loopback-only; server+client wrapped in strace -f -c; timing not used for performance",
        "bulk_bytes_per_direction": args.bulk_bytes,
        "idle_seconds": args.idle_seconds,
        "trace_server": trace_server,
        "trace_client": trace_client,
    }
    try:
        server_cfg, client_cfg, tunnel_port, socks_port, cstatus, sstatus, stext, ctext = write_configs(tmpdir)
        raw["config_server"] = stext
        raw["config_client"] = ctext
        port_file = os.path.join(tmpdir, "echo.port")
        echo_proc, echo_logf = start_proc(
            [args.dataplane, "echo", "--port", "0", "--port-file", port_file],
            os.path.join(logs_dir, f"bench-syscall-{name}-echo.log"),
        )
        deadline = time.monotonic() + 5.0
        echo_port = None
        while time.monotonic() < deadline:
            try:
                echo_port = int(open(port_file, encoding="ascii").read().strip())
                break
            except Exception:
                time.sleep(0.005)
        if echo_port is None:
            raise RuntimeError("echo port timeout")

        for path in (trace_server, trace_client):
            try:
                os.unlink(path)
            except OSError:
                pass
        server_log = os.path.join(logs_dir, f"bench-syscall-{name}-server.log")
        client_log = os.path.join(logs_dir, f"bench-syscall-{name}-client.log")
        server, server_logf = start_proc(
            [
                "strace",
                "-f",
                "-c",
                "-o",
                trace_server,
                binary,
                "server",
                "--config",
                server_cfg,
            ],
            server_log,
        )
        time.sleep(0.2)
        if server.poll() is not None:
            raise RuntimeError(f"traced server exited early rc={server.returncode}")
        client, client_logf = start_proc(
            [
                "strace",
                "-f",
                "-c",
                "-o",
                trace_client,
                binary,
                "client",
                "--config",
                client_cfg,
            ],
            client_log,
        )
        st = wait_ready(cstatus, timeout=30.0)
        raw["ready_status"] = st
        wait_ready(sstatus, timeout=10.0)

        helper_cmd = [
            args.dataplane,
            "bulk",
            "--socks-port",
            str(socks_port),
            "--target-port",
            str(echo_port),
            "--streams",
            "1",
            "--bytes",
            str(args.bulk_bytes),
            "--chunk",
            "65536",
        ]
        t0 = time.monotonic()
        hr = subprocess.run(
            helper_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
        bulk_wall = time.monotonic() - t0
        if hr.returncode != 0:
            raise RuntimeError(
                f"bulk helper failed rc={hr.returncode} out={hr.stdout!r} err={hr.stderr!r}"
            )
        bulk = None
        for line in reversed(hr.stdout.splitlines()):
            if line.strip().startswith("{"):
                bulk = json.loads(line.strip())
                break
        if bulk is None or not bulk.get("ok"):
            raise RuntimeError(f"bulk result invalid: {hr.stdout!r}")
        raw["bulk_result"] = bulk
        raw["bulk_wall_under_strace_s"] = bulk_wall
        time.sleep(float(args.idle_seconds))
        raw["status_after_workload"] = {
            "client": http_status(cstatus),
            "server": http_status(sstatus),
        }
        # Stop traced processes in a controlled manner so strace writes summaries.
        raw["server_child_pids"] = stop_traced_group(server, server_logf)
        server = None
        raw["client_child_pids"] = stop_traced_group(client, client_logf)
        client = None
        time.sleep(0.1)
        sc, stotal, stext_raw = parse_strace_c(trace_server)
        cc, ctotal, ctext_raw = parse_strace_c(trace_client)
        if not sc or not cc:
            raise RuntimeError(
                f"empty strace summaries: server={len(sc)} client={len(cc)}"
            )
        combined = combine_counts(sc, cc)
        raw["syscalls"] = {
            "server": sc,
            "client": cc,
            "combined": combined,
            "server_total": stotal,
            "client_total": ctotal,
            "combined_total_calls": stotal.get("calls", 0) + ctotal.get("calls", 0),
        }
        raw["trace_server_head"] = stext_raw[:4000]
        raw["trace_client_head"] = ctext_raw[:4000]
        raw["ok"] = True
        with open(raw_path, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)
        print(
            f"OK syscall {name}: bulk_elapsed={bulk['elapsed_s']:.3f}s "
            f"strace_wall={bulk_wall:.2f}s "
            f"calls server={sc and raw['syscalls']['server_total'].get('calls')} "
            f"client={raw['syscalls']['client_total'].get('calls')} "
            f"combined={raw['syscalls']['combined_total_calls']}",
            flush=True,
        )
        return raw
    except Exception as e:
        raw["ok"] = False
        raw["error"] = f"{type(e).__name__}: {e}"
        with open(raw_path, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)
        raise
    finally:
        if client is not None:
            stop_traced_group(client, client_logf, timeout=3.0)
        if server is not None:
            stop_traced_group(server, server_logf, timeout=3.0)
        if echo_proc is not None:
            if echo_proc.poll() is None:
                echo_proc.terminate()
                try:
                    echo_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    echo_proc.kill()
            if echo_logf:
                echo_logf.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", action="append", required=True, help="NAME=/path/to/homerelay")
    ap.add_argument("--dataplane", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--bulk-bytes", type=int, default=4 * 1024 * 1024)
    ap.add_argument("--idle-seconds", type=float, default=3.0)
    args = ap.parse_args()
    variants = {}
    for spec in args.variant:
        name, path = spec.split("=", 1)
        variants[name] = os.path.abspath(path)
    os.makedirs(args.out_dir, exist_ok=True)
    logs_dir = os.path.join(args.out_dir, "bench-logs")
    os.makedirs(logs_dir, exist_ok=True)
    all_results = {}
    for name, binary in variants.items():
        # Retry once on transient fixture failure.
        attempt = 0
        while True:
            attempt += 1
            try:
                all_results[name] = run_variant(args, name, binary, args.out_dir, logs_dir)
                break
            except Exception as e:
                print(f"FAIL syscall {name} attempt={attempt}: {e}", file=sys.stderr, flush=True)
                if attempt >= 2:
                    raise
                time.sleep(0.5)
    summary_path = os.path.join(args.out_dir, "bench-syscalls-summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "meta": {
                    "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "host": platform.platform(),
                    "bulk_bytes_per_direction": args.bulk_bytes,
                    "idle_seconds": args.idle_seconds,
                    "note": "strace -f -c overhead: timings not used for performance",
                },
                "results": all_results,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )
    print(f"WROTE {summary_path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
