// Port selection, "who is holding this port", and tiny std-only HTTP probes
use crate::sys;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn local(port: u16) -> SocketAddr { SocketAddr::from(([127, 0, 0, 1], port)) }

/// Windows lets 127.0.0.1 bind next to a 0.0.0.0 listener, so try connecting first.
pub fn bind_free(port: u16) -> Option<TcpListener> {
    if TcpStream::connect_timeout(&local(port), Duration::from_millis(300)).is_ok() { return None }
    TcpListener::bind(local(port)).ok()
}

/// Bind `want`, or the next free port within 50; returns a warning describing the holder.
pub fn bind_next(want: u16) -> Result<(TcpListener, u16, Option<String>), String> {
    let mut warn = None;
    for p in want..=want.saturating_add(50) {
        if p == 0 { continue }
        if let Some(l) = bind_free(p) { return Ok((l, p, warn)) }
        if warn.is_none() { warn = Some(describe(p)) }
    }
    Err(format!("no free port in {want}..{}", want.saturating_add(50)))
}

fn out(cmd: &str, args: &[&str]) -> String { sys::run_timeout(cmd, args, 15).map(|(_, o)| o).unwrap_or_default() }

/// PIDs listening on a TCP port.
pub fn holders(port: u16) -> Vec<u32> {
    let mut v = Vec::new();
    if cfg!(windows) {
        for l in out("netstat", &["-ano"]).lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            // state column is localized; a listener is the row whose foreign address is all zero
            if f.len() >= 5 && f[0] == "TCP" && f[1].ends_with(&format!(":{port}")) && (f[2] == "0.0.0.0:0" || f[2] == "[::]:0") {
                if let Ok(p) = f[f.len() - 1].parse() { v.push(p) }
            }
        }
    } else if cfg!(target_os = "macos") {
        v.extend(out("lsof", &["-nP", "-t", &format!("-iTCP:{port}"), "-sTCP:LISTEN"]).split_whitespace().filter_map(|x| x.parse::<u32>().ok()));
    } else {
        let mut inodes = Vec::new();
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            for l in std::fs::read_to_string(f).unwrap_or_default().lines().skip(1) {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() > 9 && f[3] == "0A" && f[1].rsplit(':').next().and_then(|h| u16::from_str_radix(h, 16).ok()) == Some(port) {
                    inodes.push(format!("socket:[{}]", f[9]));
                }
            }
        }
        for d in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(pid) = d.file_name().to_string_lossy().parse::<u32>() else { continue };
            for fd in std::fs::read_dir(d.path().join("fd")).into_iter().flatten().flatten() {
                if std::fs::read_link(fd.path()).map(|l| inodes.iter().any(|i| l.to_string_lossy() == *i)).unwrap_or(false) { v.push(pid); break }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

pub fn process_info(pid: u32) -> String {
    if cfg!(windows) {
        let ps = format!("$p=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; if($p){{\"$($p.Name) | $($p.CommandLine)\"}}; (Get-CimInstance Win32_Service -Filter 'ProcessId={pid}').Name");
        out("powershell", &["-NoProfile", "-NonInteractive", "-Command", &ps]).trim().replace(['\r', '\n'], " ")
    } else if cfg!(target_os = "macos") {
        out("ps", &["-o", "command=", "-p", &pid.to_string()]).trim().to_string()
    } else {
        std::fs::read(format!("/proc/{pid}/cmdline")).map(|c| String::from_utf8_lossy(&c).replace('\0', " ").trim().to_string()).unwrap_or_default()
    }
}

/// Human readable: who uses the port and the exact command that would stop it.
pub fn describe(port: u16) -> String {
    let h = holders(port);
    if h.is_empty() {
        if TcpStream::connect_timeout(&local(port), Duration::from_millis(300)).is_err() && TcpListener::bind(local(port)).is_ok() {
            return format!("port {port} is free");
        }
        let how = if cfg!(windows) { format!("netstat -ano | findstr :{port}") } else { format!("sudo ss -ltnp 'sport = :{port}'") };
        return format!("port {port} is busy, owner not visible to this user. Check with: {how}");
    }
    h.iter().map(|&pid| {
        if cfg!(windows) && pid == 4 {
            return format!("port {port} is held by PID 4 (System / HTTP.sys): do NOT kill it. Find the real service with: netsh http show servicestate");
        }
        let kill = if cfg!(windows) { format!("taskkill /PID {pid} /T /F") } else { format!("kill {pid}   (or: sudo kill {pid})") };
        format!("port {port} is used by PID {pid}: {}\n  to stop it: {kill}", process_info(pid))
    }).collect::<Vec<_>>().join("\n")
}

/// GET http://127.0.0.1:port/path, true when the status line says 200.
pub fn probe(port: u16, path: &str, secs: u64) -> bool {
    let t = Duration::from_secs(secs);
    let Ok(mut c) = TcpStream::connect_timeout(&local(port), t) else { return false };
    let _ = c.set_read_timeout(Some(t));
    if write!(c, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").is_err() { return false }
    let mut b = [0u8; 12]; // "HTTP/1.1 200"
    c.read_exact(&mut b).is_ok() && b.ends_with(b" 200")
}
