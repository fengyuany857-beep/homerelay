//! Minimal std-only data-plane helper for HR-OPT-04 controlled benchmarks.
//! Build with the pinned toolchain for x86_64-unknown-linux-musl (release).
//! Modes: echo, bulk, interactive, lowrate, verify. Loopback/test-only.

use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

fn die(msg: &str) -> ! {
    eprintln!("bench-dataplane: {msg}");
    process::exit(2);
}

fn parse_arg(args: &[String], name: &str, default: Option<&str>) -> String {
    let flag = format!("--{name}");
    for i in 0..args.len() {
        if args[i] == flag {
            if i + 1 >= args.len() {
                die(&format!("missing value for {flag}"));
            }
            return args[i + 1].clone();
        }
        if let Some(v) = args[i].strip_prefix(&format!("{flag}=")) {
            return v.to_string();
        }
    }
    match default {
        Some(v) => v.to_string(),
        None => die(&format!("missing required argument {flag}")),
    }
}

fn has_flag(args: &[String], name: &str) -> bool {
    let flag = format!("--{name}");
    args.iter().any(|a| a == &flag)
}

fn arg_usize(args: &[String], name: &str, default: Option<usize>) -> usize {
    let s = parse_arg(args, name, default.map(|_| "").as_deref());
    if s.is_empty() && default.is_some() {
        return default.unwrap();
    }
    s.parse::<usize>()
        .unwrap_or_else(|_| die(&format!("invalid --{name}: {s}")))
}

fn arg_u16(args: &[String], name: &str, default: Option<u16>) -> u16 {
    let s = parse_arg(args, name, default.map(|_| "").as_deref());
    if s.is_empty() && default.is_some() {
        return default.unwrap();
    }
    s.parse::<u16>()
        .unwrap_or_else(|_| die(&format!("invalid --{name}: {s}")))
}

fn sync_ready(enabled: bool) {
    if enabled {
        println!("READY_SYNC");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
    }
}

fn socks_connect(socks_port: u16, target_port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", socks_port))?;
    s.set_nodelay(true)?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)?;
    if greet != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SOCKS5 greeting failed: {greet:?}"),
        ));
    }
    let req = [
        0x05,
        0x01,
        0x00,
        0x01,
        127,
        0,
        0,
        1,
        (target_port >> 8) as u8,
        (target_port & 0xff) as u8,
    ];
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT rejected: {head:?}"),
        ));
    }
    match head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b)?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b)?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 unknown ATYP {other}"),
            ))
        }
    }
    Ok(s)
}

fn pattern_byte(pos: u64) -> u8 {
    ((pos % 251) as u8).wrapping_add(0x3c)
}

fn echo_main(args: &[String]) {
    let port = arg_u16(args, "port", Some(0));
    let port_file = parse_arg(args, "port-file", None);
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| die(&format!("bind: {e}")));
    let actual = listener.local_addr().unwrap().port();
    let tmp = format!("{port_file}.tmp");
    fs::write(&tmp, format!("{actual}\n")).unwrap_or_else(|e| die(&format!("write port file: {e}")));
    fs::rename(&tmp, &port_file).unwrap_or_else(|e| die(&format!("rename port file: {e}")));
    eprintln!("echo listening on 127.0.0.1:{actual}");
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    echo_conn(stream);
                });
            }
            Err(_) => continue,
        }
    }
}

fn echo_conn(mut stream: TcpStream) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn run_bulk(args: &[String]) {
    let socks_port = arg_u16(args, "socks-port", None);
    let target_port = arg_u16(args, "target-port", None);
    let streams = arg_usize(args, "streams", Some(1));
    let bytes = arg_usize(args, "bytes", Some(8 * 1024 * 1024));
    let chunk = arg_usize(args, "chunk", Some(64 * 1024));
    let ready_sync = has_flag(args, "ready-sync");
    if streams == 0 {
        die("--streams must be > 0");
    }

    // Establish all SOCKS5 streams before the timed transfer phase.
    let mut conns: Vec<TcpStream> = Vec::with_capacity(streams);
    for _ in 0..streams {
        match socks_connect(socks_port, target_port) {
            Ok(s) => conns.push(s),
            Err(e) => die(&format!("connect stream: {e}")),
        }
    }
    sync_ready(ready_sync);

    // Participants: 1 main + N reader/main stream threads + N writer threads.
    let barrier = Arc::new(Barrier::new(2 * streams + 1));
    let payload = Arc::new(std::sync::Mutex::new(Vec::<u64>::with_capacity(streams)));
    let mut handles = Vec::new();
    for (stream_id, sock) in conns.into_iter().enumerate() {
        let mut writer = match sock.try_clone() {
            Ok(s) => s,
            Err(e) => die(&format!("clone stream: {e}")),
        };
        let mut reader = sock;
        let barrier_w = barrier.clone();
        let payload = payload.clone();
        let writer_thread = thread::spawn(move || -> io::Result<()> {
            let base = (stream_id as u64) * 1_000_000_007u64;
            let mut wbuf = vec![0u8; chunk];
            let mut sent = 0usize;
            barrier_w.wait();
            while sent < bytes {
                let n = chunk.min(bytes - sent);
                for i in 0..n {
                    wbuf[i] = pattern_byte(base + sent as u64 + i as u64);
                }
                writer.write_all(&wbuf[..n])?;
                sent += n;
            }
            let _ = writer.shutdown(Shutdown::Write);
            Ok(())
        });
        let barrier_r = barrier.clone();
        handles.push(thread::spawn(move || -> bool {
            let base = (stream_id as u64) * 1_000_000_007u64;
            let mut rbuf = vec![0u8; 64 * 1024];
            barrier_r.wait();
            let mut got = 0usize;
            let mut read_res: io::Result<()> = Ok(());
            while got < bytes {
                let want = rbuf.len().min(bytes - got);
                match reader.read(&mut rbuf[..want]) {
                    Ok(0) => {
                        read_res = Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("early EOF at {got}/{bytes}"),
                        ));
                        break;
                    }
                    Ok(n) => {
                        let mut mismatch = None;
                        for i in 0..n {
                            let expect = pattern_byte(base + got as u64 + i as u64);
                            if rbuf[i] != expect {
                                mismatch = Some(got + i);
                                break;
                            }
                        }
                        if let Some(pos) = mismatch {
                            read_res = Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("byte mismatch at {pos}/{bytes}"),
                            ));
                            break;
                        }
                        got += n;
                    }
                    Err(e) => {
                        read_res = Err(e);
                        break;
                    }
                }
            }
            let write_res = writer_thread.join().unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::Other,
                    "writer thread panicked",
                ))
            });
            let ok = read_res.is_ok() && write_res.is_ok();
            if let Ok(mut p) = payload.lock() {
                p.push(if ok { (bytes as u64) * 2 } else { 0 });
            }
            if let Err(e) = read_res {
                eprintln!("stream {stream_id} read error: {e}");
            }
            if let Err(e) = write_res {
                eprintln!("stream {stream_id} write error: {e}");
            }
            ok
        }));
    }
    // Main releases barrier and starts the timer; all stream/writer threads start together.
    barrier.wait();
    let start = Instant::now();
    let mut all_ok = true;
    for h in handles {
        match h.join() {
            Ok(true) => {}
            Ok(false) => all_ok = false,
            Err(_) => all_ok = false,
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let payload_vec = payload.lock().map(|g| g.clone()).unwrap_or_default();
    let per_stream_ok = payload_vec
        .iter()
        .filter(|&&v| v == (bytes as u64) * 2)
        .count();
    println!(
        "{{\"mode\":\"bulk\",\"ok\":{},\"streams\":{},\"bytes_per_direction\":{},\"payload_total_bytes\":{},\"elapsed_s\":{:.9},\"per_stream_ok\":{}}}",
        all_ok && per_stream_ok == streams,
        streams,
        bytes,
        (streams as u64) * (bytes as u64) * 2,
        elapsed,
        per_stream_ok
    );
    if !(all_ok && per_stream_ok == streams) {
        process::exit(1);
    }
}
fn fill_message(id: usize, seq: usize, size: usize) -> Vec<u8> {
    let mut v = vec![0u8; size];
    for (i, b) in v.iter_mut().enumerate() {
        *b = ((id * 31 + seq * 17 + i) % 251) as u8;
    }
    v
}

fn run_interactive(args: &[String], lowrate: bool) {
    let socks_port = arg_u16(args, "socks-port", None);
    let target_port = arg_u16(args, "target-port", None);
    let streams = arg_usize(args, "streams", Some(1));
    let messages = arg_usize(args, "messages", if lowrate { Some(20) } else { Some(100) });
    let size = arg_usize(args, "size", Some(64));
    let interval_ms = arg_usize(args, "interval-ms", Some(100));
    let warmup = if lowrate { 0 } else { arg_usize(args, "warmup", Some(10)) };
    let ready_sync = has_flag(args, "ready-sync");
    if streams == 0 {
        die("--streams must be > 0");
    }
    let mut conns: Vec<TcpStream> = Vec::with_capacity(streams);
    for _ in 0..streams {
        match socks_connect(socks_port, target_port) {
            Ok(s) => conns.push(s),
            Err(e) => die(&format!("connect stream: {e}")),
        }
    }
    // Warmup before the ready sync so measured phase is clean.
    for (id, s) in conns.iter_mut().enumerate() {
        for seq in 0..warmup {
            let msg = fill_message(id, seq, size);
            if let Err(e) = s.write_all(&msg) {
                die(&format!("warmup write: {e}"));
            }
            let mut got = vec![0u8; size];
            if let Err(e) = s.read_exact(&mut got) {
                die(&format!("warmup read: {e}"));
            }
            if got != msg {
                die("warmup echo mismatch");
            }
        }
    }
    sync_ready(ready_sync);

    let barrier = Arc::new(Barrier::new(streams + 1));
    let start_instant = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let samples = Arc::new(std::sync::Mutex::new(Vec::<(usize, u64)>::new()));
    let failures = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut handles = Vec::new();
    for (id, mut sock) in conns.into_iter().enumerate() {
        let barrier = barrier.clone();
        let start_instant = start_instant.clone();
        let samples = samples.clone();
        let failures = failures.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            if id == 0 {
                if let Ok(mut g) = start_instant.lock() {
                    if g.is_none() {
                        *g = Some(Instant::now());
                    }
                }
            }
            let mut local = Vec::with_capacity(messages);
            for seq in 0..messages {
                let msg = fill_message(id, seq + warmup, size);
                let t0 = Instant::now();
                if let Err(e) = sock.write_all(&msg) {
                    if let Ok(mut f) = failures.lock() {
                        f.push(format!("stream {id} seq {seq} write: {e}"));
                    }
                    return;
                }
                let mut got = vec![0u8; size];
                if let Err(e) = sock.read_exact(&mut got) {
                    if let Ok(mut f) = failures.lock() {
                        f.push(format!("stream {id} seq {seq} read: {e}"));
                    }
                    return;
                }
                let ns = t0.elapsed().as_nanos() as u64;
                if got != msg {
                    if let Ok(mut f) = failures.lock() {
                        f.push(format!("stream {id} seq {seq} echo mismatch"));
                    }
                    return;
                }
                local.push((id, ns));
                if lowrate {
                    thread::sleep(Duration::from_millis(interval_ms as u64));
                }
            }
            if let Ok(mut s) = samples.lock() {
                s.extend(local);
            }
        }));
    }
    barrier.wait();
    for h in handles {
        let _ = h.join();
    }
    let end = Instant::now();
    let start = start_instant
        .lock()
        .ok()
        .and_then(|g| *g)
        .unwrap_or(end);
    let elapsed = end.duration_since(start).as_secs_f64();
    let fail_vec = failures.lock().map(|g| g.clone()).unwrap_or_default();
    let mut samples_vec = samples.lock().map(|g| g.clone()).unwrap_or_default();
    samples_vec.sort_by_key(|&(_, ns)| ns);
    let latency_ns: Vec<u64> = samples_vec.iter().map(|&(_, ns)| ns).collect();
    let latency_json = latency_ns
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ok = fail_vec.is_empty() && latency_ns.len() == streams * messages;
    let payload_total = (streams as u64) * (messages as u64) * (size as u64) * 2;
    println!(
        "{{\"mode\":\"{}\",\"ok\":{},\"streams\":{},\"messages_per_stream\":{},\"size_bytes\":{},\"interval_ms\":{},\"payload_total_bytes\":{},\"payload_each_direction_bytes\":{},\"elapsed_s\":{:.9},\"latency_ns\":[{}],\"failures\":[{}]}}",
        if lowrate { "lowrate" } else { "interactive" },
        ok,
        streams,
        messages,
        size,
        if lowrate { interval_ms } else { 0 },
        payload_total,
        payload_total / 2,
        elapsed,
        latency_json,
        fail_vec.iter().map(|s| format!("\"{}\"", s.replace('"', "'"))).collect::<Vec<_>>().join(",")
    );
    if !ok {
        for f in fail_vec {
            eprintln!("{f}");
        }
        process::exit(1);
    }
}

fn run_verify(args: &[String]) {
    let socks_port = arg_u16(args, "socks-port", None);
    let target_port = arg_u16(args, "target-port", None);
    let streams = arg_usize(args, "streams", Some(1));
    let bytes = arg_usize(args, "bytes", Some(1024));
    if streams == 0 {
        die("--streams must be > 0");
    }
    let barrier = Arc::new(Barrier::new(streams + 1));
    let mut handles = Vec::new();
    for id in 0..streams {
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || -> bool {
            let mut s = match socks_connect(socks_port, target_port) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("verify stream {id} connect: {e}");
                    return false;
                }
            };
            let mut msg = vec![0u8; bytes];
            for (i, b) in msg.iter_mut().enumerate() {
                *b = pattern_byte((id * 1000 + i) as u64);
            }
            barrier.wait();
            if let Err(e) = s.write_all(&msg) {
                eprintln!("verify stream {id} write: {e}");
                return false;
            }
            let mut got = vec![0u8; bytes];
            if let Err(e) = s.read_exact(&mut got) {
                eprintln!("verify stream {id} read: {e}");
                return false;
            }
            if got != msg {
                eprintln!("verify stream {id} mismatch");
                return false;
            }
            true
        }));
    }
    barrier.wait();
    let start = Instant::now();
    let mut ok_count = 0usize;
    for h in handles {
        if h.join().unwrap_or(false) {
            ok_count += 1;
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ok = ok_count == streams;
    println!(
        "{{\"mode\":\"verify\",\"ok\":{},\"streams\":{},\"bytes_per_stream\":{},\"payload_total_bytes\":{},\"payload_each_direction_bytes\":{},\"elapsed_s\":{:.9},\"ok_streams\":{}}}",
        ok,
        streams,
        bytes,
        (streams as u64) * (bytes as u64) * 2,
        (streams as u64) * (bytes as u64),
        elapsed,
        ok_count
    );
    if !ok {
        process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        die("usage: bench-dataplane <echo|bulk|interactive|lowrate|verify> [options]");
    }
    match args[1].as_str() {
        "echo" => echo_main(&args[2..]),
        "bulk" => run_bulk(&args[2..]),
        "interactive" => run_interactive(&args[2..], false),
        "lowrate" => run_interactive(&args[2..], true),
        "verify" => run_verify(&args[2..]),
        other => die(&format!("unknown mode {other}")),
    }
}
