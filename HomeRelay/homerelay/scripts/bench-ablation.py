#!/usr/bin/env python3
"""HR-OPT-04 controlled release-vs-release ablation benchmark for HomeRelay.

Runs A/B/C/D variant binaries (server+client pairs) on x86_64 musl loopback with
identical config, workload and sampling.  Does not use debug builds and does not
claim Cortex-A5/WS1608 performance.  See state/BENCH-PLAN.md for the frozen plan.

Each run starts fresh server/client processes (reconnect restarts only the server),
collects RSS/CPU/RSS-HWM/latency/status, writes one raw JSON file, and appends to
the summary JSON.  The data-plane helper (bench-dataplane.rs) is a std-only Rust
program compiled separately for x86_64-unknown-linux-musl.
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import platform
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
CLK_TCK = os.sysconf("SC_CLK_TCK")
TEST_PSK_HEX = "0123456789abcdef" * 4  # obvious test-only PSK, never production

DEFAULT_PARAMS = {
    "idle_seconds": 10.0,
    "bulk_bytes_per_direction": 8 * 1024 * 1024,
    "bulk_chunk": 64 * 1024,
    "interactive_messages": 100,
    "interactive_size": 64,
    "interactive_warmup": 10,
    "lowrate_messages": 20,
    "lowrate_size": 64,
    "lowrate_interval_ms": 100,
    "reconnect_streams": [1, 4, 16],
    "reconnect_verify_bytes": 1024,
    "reconnect_restart_delay_s": 0.2,
}


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def read_file_maybe(path, default=None):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def read_rss(pid):
    with open(f"/proc/{pid}/statm", "r", encoding="ascii") as f:
        parts = f.read().split()
    return int(parts[1]) * PAGE_SIZE


def read_cpu_ticks(pid):
    with open(f"/proc/{pid}/stat", "r", encoding="ascii") as f:
        s = f.read()
    rest = s[s.rfind(")") + 2 :].split()
    return int(rest[11]) + int(rest[12])


def read_vmhwm(pid):
    text = read_file_maybe(f"/proc/{pid}/status", "")
    for line in text.splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            return int(parts[1]) * 1024
    return None


def read_threads(pid):
    text = read_file_maybe(f"/proc/{pid}/status", "")
    for line in text.splitlines():
        if line.startswith("Threads:"):
            return int(line.split()[1])
    return None


def read_fds(pid):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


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
    if "\r\n\r\n" not in text:
        raise RuntimeError(f"status response missing headers: {text[:120]!r}")
    return json.loads(text.split("\r\n\r\n", 1)[1].strip())


def wait_ready(status_port, timeout=15.0, min_generation=1, prev_generation=None):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            st = http_status(status_port)
            last = st
            gen = int(st.get("session_generation", 0))
            gen_ok = gen > prev_generation if prev_generation is not None else gen >= min_generation
            if st.get("state") == "READY" and gen_ok:
                return st
        except Exception:
            pass
        time.sleep(0.02)
    raise RuntimeError(f"wait READY timeout (last={last})")


def rss_stats(samples, vmhwm=None):
    if not samples:
        return {
            "samples": 0,
            "min_bytes": None,
            "median_bytes": None,
            "max_bytes": None,
            "final_bytes": None,
            "vmhwm_bytes": vmhwm,
            "peak_bytes": vmhwm,
        }
    ordered = sorted(samples)
    return {
        "samples": len(samples),
        "min_bytes": min(samples),
        "median_bytes": int(statistics.median(samples)),
        "p95_bytes": ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))],
        "max_bytes": max(samples),
        "final_bytes": samples[-1],
        "vmhwm_bytes": vmhwm,
        "peak_bytes": max(max(samples), vmhwm) if vmhwm is not None else max(samples),
    }


def percentile_linear(sorted_vals, p):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = p * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    return float(sorted_vals[lo]) + (float(sorted_vals[hi]) - float(sorted_vals[lo])) * (pos - lo)


def latency_summary_ns(samples_ns):
    if not samples_ns:
        return None
    ordered = sorted(samples_ns)
    ms = lambda v: v / 1_000_000.0
    return {
        "count": len(ordered),
        "min_ms": ms(ordered[0]),
        "p50_ms": ms(percentile_linear(ordered, 0.50)),
        "p95_ms": ms(percentile_linear(ordered, 0.95)),
        "p99_ms": ms(percentile_linear(ordered, 0.99)),
        "max_ms": ms(ordered[-1]),
        "mean_ms": ms(statistics.fmean(ordered)),
        "percentile_method": "linear interpolation at p*(n-1)",
    }


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class RssSampler:
    def __init__(self, pids, interval):
        self.pids = dict(pids)
        self.interval = interval
        self.samples = {k: [] for k in pids}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self.stop.is_set():
            for name, pid in self.pids.items():
                try:
                    self.samples[name].append(read_rss(pid))
                except OSError:
                    pass
            self.stop.wait(self.interval)

    def start(self):
        self.thread.start()

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=2.0)
        return self.samples


def write_configs(tmpdir):
    os.chmod(tmpdir, 0o700)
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
    server_text = f'''# HR-OPT-04 controlled benchmark fixture (loopback only, test-only PSK)
tunnel_listen = "127.0.0.1:{tunnel_port}"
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
    client_text = f'''# HR-OPT-04 controlled benchmark fixture (loopback only, test-only PSK)
server_addr = "127.0.0.1:{tunnel_port}"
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
    return {
        "server_cfg": server_cfg,
        "client_cfg": client_cfg,
        "server_text": server_text,
        "client_text": client_text,
        "tunnel_port": tunnel_port,
        "socks_port": socks_port,
        "client_status_port": client_status_port,
        "server_status_port": server_status_port,
    }


def start_proc(argv, log_path):
    logf = open(log_path, "ab", buffering=0)
    p = subprocess.Popen(argv, stdout=logf, stderr=subprocess.STDOUT)
    return p, logf


def stop_proc(proc, logf=None):
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
    if logf is not None:
        try:
            logf.close()
        except OSError:
            pass


def start_echo(dataplane, tmpdir, log_path):
    port_file = os.path.join(tmpdir, "echo.port")
    try:
        os.unlink(port_file)
    except OSError:
        pass
    proc, logf = start_proc(
        [dataplane, "echo", "--port", "0", "--port-file", port_file], log_path
    )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"echo helper exited early rc={proc.returncode}")
        text = read_file_maybe(port_file)
        if text:
            try:
                return proc, logf, int(text.strip())
            except ValueError:
                pass
        time.sleep(0.005)
    stop_proc(proc, logf)
    raise RuntimeError("echo helper port file timeout")


def wait_status_payload(status_port, expected_total, timeout=1.5):
    deadline = time.monotonic() + timeout
    t0 = time.monotonic()
    last = None
    while time.monotonic() < deadline:
        try:
            st = http_status(status_port)
            last = st
            total = int(st.get("bytes_up", 0)) + int(st.get("bytes_down", 0))
            if total == expected_total:
                return True, (time.monotonic() - t0) * 1000.0, st
        except Exception:
            pass
        time.sleep(0.02)
    return False, (time.monotonic() - t0) * 1000.0, last


class RunContext:
    def __init__(self, args, variant, binary, round_no, scenario, streams, raw_path, logs_dir, params, run_log):
        self.args = args
        self.variant = variant
        self.binary = binary
        self.round_no = round_no
        self.scenario = scenario
        self.streams = streams
        self.raw_path = raw_path
        self.logs_dir = logs_dir
        self.params = params
        self.run_log = run_log
        self.tmpdir = None
        self.echo_proc = None
        self.echo_logf = None
        self.server = None
        self.server_logf = None
        self.client = None
        self.client_logf = None

    def log(self, msg):
        line = f"[{datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        with open(self.run_log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def cleanup(self):
        stop_proc(self.client, self.client_logf)
        stop_proc(self.server, self.server_logf)
        stop_proc(self.echo_proc, self.echo_logf)
        self.client = self.server = self.echo_proc = None
        if self.tmpdir and os.path.isdir(self.tmpdir):
            shutil.rmtree(self.tmpdir, ignore_errors=True)


def make_raw_base(ctx, cfg, binary_info):
    return {
        "tool": "scripts/bench-ablation.py",
        "script_sha256": binary_info["script_sha256"],
        "dataplane_sha256": binary_info["dataplane_sha256"],
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "variant": ctx.variant,
        "round": ctx.round_no,
        "scenario": ctx.scenario,
        "streams": ctx.streams,
        "variant_binary": ctx.binary,
        "variant_binary_sha256": binary_info["variant_sha256"][ctx.variant],
        "variant_binary_size_bytes": binary_info["variant_size"][ctx.variant],
        "params": ctx.params,
        "fixture": {
            "network": "loopback IPv4 127.0.0.1",
            "worker_threads": 2,
            "max_business_streams": 16,
            "relay_buffer_bytes": 8192,
            "yamux_recv_window_cap": 5242880,
            "handshake_timeout_secs": 5,
            "heartbeat_interval_secs": 15,
            "heartbeat_timeout_secs": 10,
            "client_led_enabled": False,
            "allow_private_cidrs": ["127.0.0.1/32"],
            "test_psk": "fixed-obvious-test-only",
            "config_server": cfg["server_text"],
            "config_client": cfg["client_text"],
        },
    }


def run_once(args, variant, binary, round_no, scenario, streams, params, out_dir, logs_dir, run_log, binary_info):
    streams_for_name = streams if streams is not None else 0
    raw_path = os.path.join(
        out_dir, f"bench-raw-{variant}-{scenario}-n{streams_for_name}-r{round_no}.json"
    )
    ctx = RunContext(
        args, variant, binary, round_no, scenario, streams, raw_path, logs_dir, params, run_log
    )
    log_prefix = f"bench-{variant}-{scenario}-n{streams_for_name}-r{round_no}"
    server_log = os.path.join(logs_dir, log_prefix + "-server.log")
    client_log = os.path.join(logs_dir, log_prefix + "-client.log")
    echo_log = os.path.join(logs_dir, log_prefix + "-echo.log")
    helper_log = os.path.join(logs_dir, log_prefix + "-helper.log")

    ctx.tmpdir = tempfile.mkdtemp(prefix=f"hr04-{variant}-", dir=out_dir)
    cfg = write_configs(ctx.tmpdir)
    raw = make_raw_base(ctx, cfg, binary_info)
    raw.update(
        {
            "server_log": server_log,
            "client_log": client_log,
            "echo_log": echo_log,
            "helper_log": helper_log,
        }
    )
    try:
        need_echo = scenario in ("bulk", "interactive", "lowrate", "reconnect")
        echo_port = None
        if need_echo:
            ctx.echo_proc, ctx.echo_logf, echo_port = start_echo(
                args.dataplane, ctx.tmpdir, echo_log
            )
            raw["echo_port"] = echo_port
        ctx.server, ctx.server_logf = start_proc(
            [binary, "server", "--config", cfg["server_cfg"]], server_log
        )
        time.sleep(0.15)
        if ctx.server.poll() is not None:
            raise RuntimeError(f"server exited early rc={ctx.server.returncode}")
        t_start_client = time.monotonic()
        ctx.client, ctx.client_logf = start_proc(
            [binary, "client", "--config", cfg["client_cfg"]], client_log
        )
        st_ready = wait_ready(cfg["client_status_port"], timeout=15.0)
        raw["startup_ready_ms"] = (time.monotonic() - t_start_client) * 1000.0
        raw["status_ready"] = st_ready
        server_wait = wait_ready(cfg["server_status_port"], timeout=5.0)
        raw["server_status_ready"] = server_wait

        client_pid = ctx.client.pid
        server_pid = ctx.server.pid

        def base_status():
            return {
                "client": http_status(cfg["client_status_port"]),
                "server": http_status(cfg["server_status_port"]),
                "client_threads": read_threads(client_pid),
                "server_threads": read_threads(server_pid),
                "client_fds": read_fds(client_pid),
                "server_fds": read_fds(server_pid),
            }

        raw["resources_before"] = base_status()

        if scenario == "idle":
            idle_s = float(params["idle_seconds"])
            time.sleep(0.2)
            r = RssSampler({"client": client_pid, "server": server_pid}, 0.05)
            c0 = read_cpu_ticks(client_pid)
            s0 = read_cpu_ticks(server_pid)
            t0 = time.monotonic()
            r.start()
            time.sleep(idle_s)
            elapsed = time.monotonic() - t0
            samples = r.finish()
            c1 = read_cpu_ticks(client_pid)
            s1 = read_cpu_ticks(server_pid)
            raw.update(
                {
                    "phase": "idle",
                    "duration_s": elapsed,
                    "payload_total_bytes": 0,
                    "payload_each_direction_bytes": 0,
                    "throughput_mib_s": None,
                    "cpu_ticks": {
                        "client": c1 - c0,
                        "server": s1 - s0,
                        "total": (c1 - c0) + (s1 - s0),
                        "clk_tck": CLK_TCK,
                    },
                    "cpu_s": ((c1 - c0) + (s1 - s0)) / CLK_TCK,
                    "cpu_pct_single_core": ((c1 - c0) + (s1 - s0))
                    / CLK_TCK
                    / elapsed
                    * 100.0,
                    "cpu_ns_per_byte": None,
                    "cpu_ms_per_MiB": None,
                    "rss": {
                        "client": rss_stats(
                            samples["client"], read_vmhwm(client_pid)
                        ),
                        "server": rss_stats(
                            samples["server"], read_vmhwm(server_pid)
                        ),
                    },
                }
            )
            raw["status_after"] = {
                "client": http_status(cfg["client_status_port"]),
                "server": http_status(cfg["server_status_port"]),
            }
            raw["resources_after"] = base_status()

        elif scenario in ("bulk", "interactive", "lowrate"):
            if scenario == "bulk":
                helper_cmd = [
                    args.dataplane,
                    "bulk",
                    "--socks-port",
                    str(cfg["socks_port"]),
                    "--target-port",
                    str(echo_port),
                    "--streams",
                    str(streams),
                    "--bytes",
                    str(params["bulk_bytes_per_direction"]),
                    "--chunk",
                    str(params["bulk_chunk"]),
                    "--ready-sync",
                ]
                payload_expected = 2 * streams * params["bulk_bytes_per_direction"]
                payload_status_expected = payload_expected
                sample_interval = 0.02
            elif scenario == "interactive":
                helper_cmd = [
                    args.dataplane,
                    "interactive",
                    "--socks-port",
                    str(cfg["socks_port"]),
                    "--target-port",
                    str(echo_port),
                    "--streams",
                    str(streams),
                    "--messages",
                    str(params["interactive_messages"]),
                    "--size",
                    str(params["interactive_size"]),
                    "--warmup",
                    str(params["interactive_warmup"]),
                    "--ready-sync",
                ]
                payload_expected = (
                    2 * streams * params["interactive_messages"] * params["interactive_size"]
                )
                # Warmup messages also pass through the relay counters before the measured phase.
                payload_status_expected = payload_expected + (
                    2
                    * streams
                    * params["interactive_warmup"]
                    * params["interactive_size"]
                )
                sample_interval = 0.05
            else:
                helper_cmd = [
                    args.dataplane,
                    "lowrate",
                    "--socks-port",
                    str(cfg["socks_port"]),
                    "--target-port",
                    str(echo_port),
                    "--streams",
                    str(streams),
                    "--messages",
                    str(params["lowrate_messages"]),
                    "--size",
                    str(params["lowrate_size"]),
                    "--interval-ms",
                    str(params["lowrate_interval_ms"]),
                    "--ready-sync",
                ]
                payload_expected = (
                    2 * streams * params["lowrate_messages"] * params["lowrate_size"]
                )
                payload_status_expected = payload_expected
                sample_interval = 0.05
            raw["helper_command"] = helper_cmd
            helper_logf = open(helper_log, "wb", buffering=0)
            proc = subprocess.Popen(
                helper_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=helper_logf,
                text=True,
            )
            ready_line = None
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if line:
                    ready_line = line.strip()
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.005)
            if ready_line != "READY_SYNC":
                err = read_file_maybe(helper_log, "")
                stop = "not started"
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
                helper_logf.close()
                raise RuntimeError(
                    f"helper did not reach READY_SYNC (line={ready_line!r}, rc={proc.returncode}, stderr={err[-1000:]})"
                )
            r = RssSampler(
                {"client": client_pid, "server": server_pid}, sample_interval
            )
            c0 = read_cpu_ticks(client_pid)
            s0 = read_cpu_ticks(server_pid)
            r.start()
            wall0 = time.monotonic()
            proc.stdin.write("\n")
            proc.stdin.flush()
            try:
                out, err = proc.communicate(timeout=240)
            finally:
                wall1 = time.monotonic()
                samples = r.finish()
                c1 = read_cpu_ticks(client_pid)
                s1 = read_cpu_ticks(server_pid)
                helper_logf.close()
            if proc.returncode != 0:
                raise RuntimeError(
                    f"helper failed rc={proc.returncode} out={out!r} err={err!r}"
                )
            helper_result = None
            for line in reversed((out or "").splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    helper_result = json.loads(line)
                    break
            if helper_result is None:
                raise RuntimeError(f"helper produced no JSON result: out={out!r}")
            if not helper_result.get("ok"):
                raise RuntimeError(f"helper reported not ok: {helper_result}")
            elapsed = float(helper_result["elapsed_s"])
            payload_total = int(helper_result["payload_total_bytes"])
            payload_each = payload_total // 2
            if payload_total != payload_expected:
                raise RuntimeError(
                    f"payload mismatch helper={payload_total} expected={payload_expected}"
                )
            cpu_ticks_total = (c1 - c0) + (s1 - s0)
            cpu_s = cpu_ticks_total / CLK_TCK
            raw.update(
                {
                    "phase": "transfer",
                    "duration_s": elapsed,
                    "wall_s": wall1 - wall0,
                    "payload_total_bytes": payload_total,
                    "payload_each_direction_bytes": payload_each,
                    "throughput_mib_s": (
                        payload_total / elapsed / 1_048_576.0 if elapsed > 0 else None
                    ),
                    "cpu_ticks": {
                        "client": c1 - c0,
                        "server": s1 - s0,
                        "total": cpu_ticks_total,
                        "clk_tck": CLK_TCK,
                    },
                    "cpu_s": cpu_s,
                    "cpu_pct_single_core": (
                        cpu_s / elapsed * 100.0 if elapsed > 0 else None
                    ),
                    "cpu_ns_per_byte": (
                        cpu_s * 1e9 / payload_total if payload_total > 0 else None
                    ),
                    "cpu_ms_per_MiB": (
                        cpu_s * 1000.0 / (payload_total / 1_048_576.0)
                        if payload_total > 0
                        else None
                    ),
                    "rss": {
                        "client": rss_stats(
                            samples["client"], read_vmhwm(client_pid)
                        ),
                        "server": rss_stats(
                            samples["server"], read_vmhwm(server_pid)
                        ),
                    },
                    "helper_result": {
                        k: v
                        for k, v in helper_result.items()
                        if k != "latency_ns"
                    },
                }
            )
            if "latency_ns" in helper_result:
                lat_ns = helper_result["latency_ns"]
                raw["latency_ns"] = lat_ns
                raw["latency_ms"] = latency_summary_ns(lat_ns)
            matched, match_ms, st_match = wait_status_payload(
                cfg["client_status_port"], payload_status_expected, timeout=1.5
            )
            raw["status_match"] = matched
            raw["status_match_ms"] = match_ms
            raw["status_after"] = {
                "client": st_match or http_status(cfg["client_status_port"]),
                "server": http_status(cfg["server_status_port"]),
            }
            raw["resources_after"] = base_status()

        elif scenario == "reconnect":
            st_before = http_status(cfg["client_status_port"])
            gen_before = int(st_before.get("session_generation", 0))
            raw["status_before"] = {
                "client": st_before,
                "server": http_status(cfg["server_status_port"]),
            }
            t_kill = time.monotonic()
            ctx.server.kill()
            ctx.server.wait(timeout=5)
            if ctx.server_logf:
                ctx.server_logf.close()
                ctx.server_logf = None
            time.sleep(float(params["reconnect_restart_delay_s"]))
            t_restart = time.monotonic()
            ctx.server, ctx.server_logf = start_proc(
                [binary, "server", "--config", cfg["server_cfg"]], server_log
            )
            st_after = wait_ready(
                cfg["client_status_port"], timeout=25.0, prev_generation=gen_before
            )
            t_ready = time.monotonic()
            raw["reconnect_kill_to_ready_ms"] = (t_ready - t_kill) * 1000.0
            raw["reconnect_restart_to_ready_ms"] = (t_ready - t_restart) * 1000.0
            raw["generation_before"] = gen_before
            raw["generation_after"] = int(st_after.get("session_generation", 0))
            raw["status_after_ready"] = st_after
            raw["status_after_kill"] = st_before
            # Verify N new streams after reconnect.
            verify_cmd = [
                args.dataplane,
                "verify",
                "--socks-port",
                str(cfg["socks_port"]),
                "--target-port",
                str(echo_port),
                "--streams",
                str(streams),
                "--bytes",
                str(params["reconnect_verify_bytes"]),
            ]
            raw["helper_command"] = verify_cmd
            v0 = time.monotonic()
            vr = subprocess.run(
                verify_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            v1 = time.monotonic()
            with open(helper_log, "a", encoding="utf-8") as f:
                f.write(vr.stdout)
                f.write(vr.stderr)
            if vr.returncode != 0:
                raise RuntimeError(
                    f"reconnect verify failed rc={vr.returncode} out={vr.stdout!r} err={vr.stderr!r}"
                )
            vres = None
            for line in reversed(vr.stdout.splitlines()):
                if line.strip().startswith("{"):
                    vres = json.loads(line.strip())
                    break
            if vres is None or not vres.get("ok"):
                raise RuntimeError(f"verify result invalid: {vr.stdout!r}")
            payload_total = int(vres["payload_total_bytes"])
            matched, match_ms, st_match = wait_status_payload(
                cfg["client_status_port"], payload_total, timeout=1.5
            )
            raw.update(
                {
                    "phase": "reconnect",
                    "duration_s": (t_ready - t_kill),
                    "wall_s": v1 - v0,
                    "payload_total_bytes": payload_total,
                    "payload_each_direction_bytes": payload_total // 2,
                    "throughput_mib_s": None,
                    "cpu_ticks": None,
                    "cpu_s": None,
                    "cpu_pct_single_core": None,
                    "cpu_ns_per_byte": None,
                    "cpu_ms_per_MiB": None,
                    "helper_result": vres,
                    "status_match": matched,
                    "status_match_ms": match_ms,
                    "status_after": {
                        "client": st_match or http_status(cfg["client_status_port"]),
                        "server": http_status(cfg["server_status_port"]),
                    },
                    "rss": {
                        "client": rss_stats([read_rss(client_pid)], read_vmhwm(client_pid)),
                        "server": rss_stats([read_rss(ctx.server.pid)], read_vmhwm(ctx.server.pid)),
                    },
                }
            )
            raw["resources_after"] = {
                "client_threads": read_threads(client_pid),
                "server_threads": read_threads(ctx.server.pid),
                "client_fds": read_fds(client_pid),
                "server_fds": read_fds(ctx.server.pid),
            }
        else:
            raise RuntimeError(f"unknown scenario {scenario}")

        raw["ok"] = True
        with open(raw_path, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)
        return raw
    except Exception as e:
        raw["ok"] = False
        raw["error"] = f"{type(e).__name__}: {e}"
        raw["server_log_tail"] = (read_file_maybe(server_log, "") or "")[-2000:]
        raw["client_log_tail"] = (read_file_maybe(client_log, "") or "")[-2000:]
        raw["echo_log_tail"] = (read_file_maybe(echo_log, "") or "")[-1000:]
        with open(raw_path, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)
        raise
    finally:
        ctx.cleanup()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", action="append", required=True, help="NAME=/path/to/homerelay")
    ap.add_argument("--dataplane", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--scenarios", default="idle,bulk,interactive,lowrate,reconnect")
    ap.add_argument("--streams", default="1,4,16")
    ap.add_argument("--idle-seconds", type=float, default=DEFAULT_PARAMS["idle_seconds"])
    ap.add_argument(
        "--bulk-bytes",
        type=int,
        default=DEFAULT_PARAMS["bulk_bytes_per_direction"],
    )
    ap.add_argument(
        "--interactive-messages",
        type=int,
        default=DEFAULT_PARAMS["interactive_messages"],
    )
    ap.add_argument(
        "--lowrate-messages", type=int, default=DEFAULT_PARAMS["lowrate_messages"]
    )
    ap.add_argument("--summary-name", default="bench-summary.json")
    args = ap.parse_args()

    variants = {}
    for spec in args.variant:
        if "=" not in spec:
            ap.error(f"--variant requires NAME=PATH, got {spec!r}")
        name, path = spec.split("=", 1)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            ap.error(f"variant binary not executable: {path}")
        variants[name] = os.path.abspath(path)
    variant_order = list(variants.keys())
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    streams_list = [int(s) for s in args.streams.split(",") if s.strip()]

    params = dict(DEFAULT_PARAMS)
    params["idle_seconds"] = args.idle_seconds
    params["bulk_bytes_per_direction"] = args.bulk_bytes
    params["interactive_messages"] = args.interactive_messages
    params["lowrate_messages"] = args.lowrate_messages

    os.makedirs(args.out_dir, exist_ok=True)
    logs_dir = os.path.join(args.out_dir, "bench-logs")
    os.makedirs(logs_dir, exist_ok=True)
    run_log = os.path.join(args.out_dir, "bench-run.log")
    script_path = os.path.abspath(__file__)
    binary_info = {
        "script_sha256": sha256_file(script_path),
        "dataplane_sha256": sha256_file(args.dataplane),
        "variant_sha256": {k: sha256_file(v) for k, v in variants.items()},
        "variant_size": {k: os.path.getsize(v) for k, v in variants.items()},
    }
    meta = {
        "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "uname": " ".join(platform.uname()),
            "cpu_count": os.cpu_count(),
            "page_size": PAGE_SIZE,
            "clk_tck": CLK_TCK,
            "python": sys.version.split()[0],
            "loadavg_start": list(os.getloadavg()),
        },
        "variants": variants,
        "variant_order": variant_order,
        "binary_info": binary_info,
        "params": params,
        "rounds": args.rounds,
        "scenarios": scenarios,
        "streams": streams_list,
        "dataplane": args.dataplane,
        "script": script_path,
    }
    with open(run_log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"meta": meta}, ensure_ascii=False) + "\n")
    print(json.dumps({"meta": meta}, ensure_ascii=False), flush=True)

    results = []
    t_bench0 = time.monotonic()
    for round_no in range(1, args.rounds + 1):
        # Alternate variant order each round: rotate left by round-1.
        shift = (round_no - 1) % len(variant_order)
        order = variant_order[shift:] + variant_order[:shift]
        for variant in order:
            binary = variants[variant]
            for scenario in scenarios:
                if scenario == "idle":
                    runs = [None]
                elif scenario == "reconnect":
                    runs = [int(s) for s in params.get("reconnect_streams", streams_list)]
                else:
                    runs = list(streams_list)
                for streams in runs:
                    attempt = 0
                    while True:
                        attempt += 1
                        t0 = time.monotonic()
                        try:
                            raw = run_once(
                                args,
                                variant,
                                binary,
                                round_no,
                                scenario,
                                streams,
                                params,
                                args.out_dir,
                                logs_dir,
                                run_log,
                                binary_info,
                            )
                            dt = time.monotonic() - t0
                            results.append(raw)
                            msg = (
                                f"OK {variant} round={round_no} {scenario} n={streams} "
                                f"wall={dt:.2f}s dur={raw.get('duration_s')} "
                                f"payload={raw.get('payload_total_bytes')} "
                                f"thr={raw.get('throughput_mib_s')} "
                                f"cpu_s={raw.get('cpu_s')}"
                            )
                            print(msg, flush=True)
                            with open(run_log, "a", encoding="utf-8") as f:
                                f.write(msg + "\n")
                            break
                        except Exception as e:
                            msg = (
                                f"FAIL {variant} round={round_no} {scenario} n={streams} "
                                f"attempt={attempt}: {type(e).__name__}: {e}"
                            )
                            print(msg, file=sys.stderr, flush=True)
                            with open(run_log, "a", encoding="utf-8") as f:
                                f.write(msg + "\n")
                            if attempt >= 2:
                                raise
                            time.sleep(0.5)
    meta["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta["elapsed_s"] = time.monotonic() - t_bench0
    meta["loadavg_end"] = list(os.getloadavg())
    summary = {"meta": meta, "results": results}
    summary_path = os.path.join(args.out_dir, args.summary_name)
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"WROTE {summary_path} ({len(results)} runs)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
