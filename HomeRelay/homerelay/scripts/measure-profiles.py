#!/usr/bin/env python3
"""x86_64 musl local profile-size and runtime measurements for HomeRelay.

All measurements are loopback-only and use an obvious test-only PSK file in a
private temporary directory.  They are host reference data only and must not be
presented as WS1608 device measurements.
"""
import argparse
import json
import os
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
RSS_TARGET = 15_000_000
# Obvious test-only fixed 32-byte PSK (never used in production).
TEST_PSK_HEX = "0123456789abcdef" * 4


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError(f"SOCKS/echo 流提前 EOF（期望 {n} 字节，实际 {len(buf)}）")
        buf.extend(chunk)
    return bytes(buf)


def socks_connect(proxy_port, dest_ip, dest_port, timeout=10.0):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    greeting = recv_exact(s, 2)
    if greeting != b"\x05\x00":
        s.close()
        raise RuntimeError(f"SOCKS5 握手失败: {greeting!r}")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(dest_ip) + struct.pack("!H", dest_port)
    s.sendall(req)
    head = recv_exact(s, 4)
    if head[0] != 5 or head[1] != 0:
        s.close()
        raise RuntimeError(f"SOCKS5 CONNECT 被拒绝: rep={head[1]}")
    atyp = head[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 4:
        recv_exact(s, 18)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    else:
        s.close()
        raise RuntimeError(f"SOCKS5 返回未知 ATYP={atyp}")
    return s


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
        raise RuntimeError(f"status 响应缺少头部: {text[:120]!r}")
    body = text.split("\r\n\r\n", 1)[1].strip()
    return json.loads(body)


def wait_ready(status_port, timeout=10.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            st = http_status(status_port)
            last = st
            if st.get("state") == "READY" and int(st.get("session_generation", 0)) >= 1:
                return st
        except Exception:
            pass
        time.sleep(0.02)
    raise RuntimeError(f"等待客户端 READY 超时，最后状态={last}")


def read_rss(pid):
    with open(f"/proc/{pid}/statm", "r", encoding="ascii") as f:
        parts = f.read().split()
    return int(parts[1]) * PAGE_SIZE


def read_cpu_ticks(pid):
    with open(f"/proc/{pid}/stat", "r", encoding="ascii") as f:
        s = f.read()
    # Fields after the comm field: state is field 3, utime=14, stime=15.
    rest = s[s.rfind(")") + 2:].split()
    return int(rest[11]) + int(rest[12])


def median(values):
    return statistics.median(values) if values else float("nan")


class EchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self.thread.start()

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(30.0)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def write_configs(tmpdir):
    psk_path = os.path.join(tmpdir, "test-psk.hex")
    with open(psk_path, "w", encoding="ascii") as f:
        f.write(TEST_PSK_HEX + "\n")
    os.chmod(psk_path, 0o600)

    tunnel_port = free_port()
    socks_port = free_port()
    status_port = free_port()

    server_cfg = os.path.join(tmpdir, "server-test.toml")
    client_cfg = os.path.join(tmpdir, "client-test.toml")
    with open(server_cfg, "w", encoding="utf-8") as f:
        f.write(
            f'''# HR-04 本机测试夹具（仅回环、测试专用 PSK）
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
log_level = "warn"
'''
        )
    with open(client_cfg, "w", encoding="utf-8") as f:
        f.write(
            f'''# HR-04 本机测试夹具（仅回环、测试专用 PSK）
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
status_listen = "127.0.0.1:{status_port}"
log_level = "warn"
'''
        )
    return server_cfg, client_cfg, tunnel_port, socks_port, status_port


def start_proc(argv, log_path):
    logf = open(log_path, "ab", buffering=0)
    p = subprocess.Popen(argv, stdout=logf, stderr=subprocess.STDOUT)
    return p, logf


def stop_proc(proc):
    if proc is None:
        return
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


def rss_stats(samples):
    if not samples:
        return {"min": None, "median": None, "max": None, "final": None}
    return {
        "min": min(samples),
        "median": int(median(samples)),
        "max": max(samples),
        "final": samples[-1],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--debug-bin", required=True)
    ap.add_argument("--release-bin", required=True)
    args = ap.parse_args()

    debug_bytes = os.path.getsize(args.debug_bin)
    release_bytes = os.path.getsize(args.release_bin)

    print("=== 双 profile 二进制体积（x86_64-unknown-linux-musl 本机数据，非 WS1608 实机） ===")
    print(f"method=os.path.getsize; debug={args.debug_bin} bytes={debug_bytes} MiB={debug_bytes/1048576:.3f}")
    print(f"release={args.release_bin} bytes={release_bytes} MiB={release_bytes/1048576:.3f}")

    tmpdir = tempfile.mkdtemp(prefix="homerelay-hr04-measure-")
    os.chmod(tmpdir, 0o700)
    echo = EchoServer()
    echo.start()
    server = None
    server_logf = None
    client = None
    client_logf = None
    log_paths = []

    try:
        server_cfg, client_cfg, tunnel_port, socks_port, status_port = write_configs(tmpdir)
        srv_log = os.path.join(tmpdir, "server.log")
        cli_log = os.path.join(tmpdir, "client.log")
        log_paths = [srv_log, cli_log]

        server, server_logf = start_proc(
            [args.release_bin, "server", "--config", server_cfg], srv_log
        )
        time.sleep(0.3)
        if server.poll() is not None:
            raise RuntimeError(f"server 启动即退出，exit={server.returncode}")
        client, client_logf = start_proc(
            [args.release_bin, "client", "--config", client_cfg], cli_log
        )
        st0 = wait_ready(status_port, timeout=10.0)
        cpid = client.pid

        print("=== release client 运行实测（x86_64 musl 本机回环，非 WS1608 实机） ===")
        print(
            "fixture=loopback-only; test_psk=obvious-fixed-test-value(not production); "
            f"client_pid={cpid}; tunnel_port={tunnel_port}; socks_port={socks_port}; status_port={status_port}"
        )
        print(
            f"initial_status state={st0.get('state')} generation={st0.get('session_generation')} "
            f"reconnect_attempts={st0.get('reconnect_attempts')}"
        )

        # 1) 空闲 RSS / CPU：10 秒，每 0.1 秒读 /proc/<pid>/statm 第 2 字段（页数*页大小）
        idle_duration = 10.0
        idle_samples = []
        idle_cpu0 = read_cpu_ticks(cpid)
        t0 = time.monotonic()
        while True:
            now = time.monotonic()
            if now - t0 >= idle_duration:
                break
            idle_samples.append(read_rss(cpid))
            time.sleep(0.1)
        t1 = time.monotonic()
        idle_cpu1 = read_cpu_ticks(cpid)
        idle_cpu_pct = (idle_cpu1 - idle_cpu0) / CLK_TCK / (t1 - t0) * 100.0
        idle_actual = t1 - t0
        idle_stats = rss_stats(idle_samples)
        print(
            f"idle: method=/proc/pid/statm@0.1s; duration_s={idle_actual:.2f}; samples={len(idle_samples)}; "
            f"rss_min={idle_stats['min']} rss_median={idle_stats['median']} rss_max={idle_stats['max']} rss_final={idle_stats['final']}; "
            f"cpu_ticks={idle_cpu1-idle_cpu0} cpu_percent_single_core={idle_cpu_pct:.2f}"
        )

        # 2) 单流传输：16 MiB 经 SOCKS5 -> 隧道 -> 回环 echo，同时采样 RSS/CPU
        total = 16 * 1024 * 1024
        chunk = b"\xa5" * 65536
        transfer_samples = []
        stop_sampler = threading.Event()

        def sampler():
            while not stop_sampler.is_set():
                try:
                    transfer_samples.append(read_rss(cpid))
                except OSError:
                    break
                time.sleep(0.02)

        sock = socks_connect(socks_port, "127.0.0.1", echo.port, timeout=20.0)
        errors = []

        def writer():
            sent = 0
            try:
                while sent < total:
                    n = min(len(chunk), total - sent)
                    sock.sendall(chunk[:n])
                    sent += n
            except Exception as e:  # noqa: BLE001
                errors.append(f"writer: {e}")

        def reader():
            got = 0
            try:
                while got < total:
                    data = sock.recv(65536)
                    if not data:
                        errors.append(f"reader: 提前 EOF at {got}/{total}")
                        return
                    got += len(data)
            except Exception as e:  # noqa: BLE001
                errors.append(f"reader: {e}")

        sampler_thread = threading.Thread(target=sampler, daemon=True)
        transfer_cpu0 = read_cpu_ticks(cpid)
        sampler_thread.start()
        t0 = time.monotonic()
        tw = threading.Thread(target=writer)
        tr = threading.Thread(target=reader)
        tw.start()
        tr.start()
        tw.join(timeout=60)
        tr.join(timeout=60)
        t1 = time.monotonic()
        stop_sampler.set()
        sampler_thread.join(timeout=2)
        transfer_cpu1 = read_cpu_ticks(cpid)
        sock.close()
        elapsed = t1 - t0
        if errors:
            raise RuntimeError("单流传输失败: " + "; ".join(errors))
        if elapsed <= 0:
            raise RuntimeError("传输计时异常")
        mib_s = total / elapsed / 1048576.0
        mb_s = total / elapsed / 1_000_000.0
        transfer_cpu_pct = (transfer_cpu1 - transfer_cpu0) / CLK_TCK / elapsed * 100.0
        transfer_stats = rss_stats(transfer_samples)
        print(
            f"transfer: method=16MiB single SOCKS5 stream via loopback echo, concurrent send/recv, "
            f"RSS sampled every 0.02s; bytes={total}; duration_s={elapsed:.3f}; "
            f"throughput_MiB_s={mib_s:.2f}; throughput_MB_s={mb_s:.2f}; samples={len(transfer_samples)}; "
            f"rss_min={transfer_stats['min']} rss_median={transfer_stats['median']} rss_max={transfer_stats['max']}; "
            f"cpu_ticks={transfer_cpu1-transfer_cpu0} cpu_percent_single_core={transfer_cpu_pct:.2f}"
        )

        # 3) 延迟：同一 SOCKS5 流上 100 次 64B 往返（预热 5 次）
        latency_sock = socks_connect(socks_port, "127.0.0.1", echo.port, timeout=10.0)
        ping_base = b"hr04-latency-test-"
        ping = ping_base + b"\x00" * (64 - len(ping_base))
        assert len(ping) == 64
        for _ in range(5):
            latency_sock.sendall(ping)
            if recv_exact(latency_sock, len(ping)) != ping:
                raise RuntimeError("延迟预热回显不匹配")
        samples_ms = []
        for _ in range(100):
            t0 = time.perf_counter_ns()
            latency_sock.sendall(ping)
            got = recv_exact(latency_sock, len(ping))
            dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            if got != ping:
                raise RuntimeError("延迟回显不匹配")
            samples_ms.append(dt_ms)
        latency_sock.close()
        ordered = sorted(samples_ms)
        p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
        print(
            f"latency: method=single SOCKS5 stream 64B request/response through loopback echo, "
            f"warmup=5 n={len(samples_ms)}; min_ms={min(samples_ms):.3f}; mean_ms={statistics.mean(samples_ms):.3f}; "
            f"median_ms={statistics.median(samples_ms):.3f}; p95_ms={p95:.3f}; max_ms={max(samples_ms):.3f}"
        )

        # 4) 断线重连：SIGKILL server -> 0.2s 后重启同端口 -> 等 generation 递增且 READY -> 新请求成功
        gen_before = int(http_status(status_port).get("session_generation", 0))
        t_kill = time.monotonic()
        server.kill()
        server.wait(timeout=5)
        if server_logf:
            server_logf.close()
            server_logf = None
        time.sleep(0.2)
        t_restart = time.monotonic()
        server, server_logf = start_proc(
            [args.release_bin, "server", "--config", server_cfg], srv_log
        )
        deadline = t_kill + 20.0
        st_after = None
        gen_after = gen_before
        while time.monotonic() < deadline:
            try:
                st = http_status(status_port)
                if st.get("state") == "READY" and int(st.get("session_generation", 0)) > gen_before:
                    st_after = st
                    gen_after = int(st.get("session_generation", 0))
                    break
            except Exception:
                pass
            time.sleep(0.02)
        if st_after is None:
            raise RuntimeError("断线重连超时（未观察到 generation 递增且 READY）")
        t_ready = time.monotonic()
        # 验证重连后的新 SOCKS5 请求确实可用
        verify_sock = socks_connect(socks_port, "127.0.0.1", echo.port, timeout=10.0)
        verify_payload = b"homerelay-hr04-reconnect-ok"
        verify_sock.sendall(verify_payload)
        verify_got = recv_exact(verify_sock, len(verify_payload))
        verify_sock.close()
        if verify_got != verify_payload:
            raise RuntimeError("重连后新请求回显不匹配")
        print(
            f"reconnect: method=SIGKILL server then restart same loopback port after 0.2s; "
            f"poll client /status every 0.02s; gen_before={gen_before}; gen_after={gen_after}; "
            f"kill_to_ready_ms={(t_ready-t_kill)*1000:.1f}; restart_to_ready_ms={(t_ready-t_restart)*1000:.1f}; "
            f"new_socks_request_ok=yes; reconnect_attempts={st_after.get('reconnect_attempts')}; "
            f"reconnect_successes={st_after.get('reconnect_successes')}"
        )

        idle_max = idle_stats["max"]
        transfer_max = transfer_stats["max"]
        print(
            f"rss_target: target_bytes={RSS_TARGET}; idle_rss_max={idle_max}; transfer_rss_max={transfer_max}; "
            f"idle_within_target={'yes' if idle_max <= RSS_TARGET else 'NO'}; "
            f"transfer_within_target={'yes' if transfer_max <= RSS_TARGET else 'NO'}"
        )
        return 0 if (idle_max <= RSS_TARGET and transfer_max <= RSS_TARGET) else 1
    except Exception as e:
        print(f"ERROR: 测量失败: {type(e).__name__}: {e}", file=sys.stderr)
        for p in log_paths:
            if os.path.exists(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        tail = f.read()[-2000:]
                    if tail:
                        print(f"--- {os.path.basename(p)} tail ---\n{tail}", file=sys.stderr)
                except OSError:
                    pass
        return 1
    finally:
        stop_proc(client)
        stop_proc(server)
        for f in (server_logf, client_logf):
            try:
                if f:
                    f.close()
            except OSError:
                pass
        echo.close()
        try:
            for name in os.listdir(tmpdir):
                os.unlink(os.path.join(tmpdir, name))
            os.rmdir(tmpdir)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
