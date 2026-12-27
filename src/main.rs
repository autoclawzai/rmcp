// rmcp: self-hosted remote MCP server, zero crates
#![allow(clippy::all)]
mod agents;
mod autostart;
mod extra;
mod info;
mod json;
mod modules;
mod net;
mod privs;
mod sshtun;
mod sys;
mod proc;
mod tools;
mod tunnel;
mod http;

use json::J;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicU64 = AtomicU64::new(0);

const HELP: &str = "rmcp - self-hosted remote MCP server
USAGE: rmcp <command> [options]
  start      run in background (auto-restarts on crash)
  serve      run in foreground
  stop | restart | status
  url        print connector URL(s) and dashboard
  rotate     new token (old URL dies immediately)
  logs       last log lines
  monitor    live view of tool calls and server events
  autostart on|off|status [--boot] [--admin] [start options]
  elevate [--minutes N]   let agents run admin commands for a while (asks UAC/sudo here)
  elevate-stop            revoke it
  module add <name> -- <command...> | add <name> --url U | list | remove <name> | examples
  doctor         check prerequisites, show fixes
  port <N>       who uses a port and how to stop it
  isolation on|off   agent isolation, applies immediately
OPTIONS (start/serve):
  --port N              local port (default 8765; next free one is used if taken)
  --tunnel LIST         none | funnel | cloudflare | pinggy, comma separated (default none)
                        funnel = Tailscale Funnel (stable HTTPS URL, only needs Tailscale)
                        cloudflare (downloaded if missing), localhostrun, pinggy (OS ssh)
  --funnel-port P       443 | 8443 | 10000 (default: first free; never overwrites)
  --funnel-path /x      path on the funnel port (default /, or /rmcp if the port is shared)
  --no-isolation        all agents see each other's processes, searches and cwd
  --cloudflared PATH    use this cloudflared binary
  --cf-token T          named Cloudflare tunnel (stable URL)
  --cf-url URL          public URL of that named tunnel
  --pinggy-token T      Pinggy Pro token (stable URL, no 60 min limit)
  --rotate-hours N      rotate token automatically (breaks saved connector URL)
  --on-url CMD          run CMD when a URL changes (env MCP_URL)
Connector URL may end with ?agent=NAME to get a named, resumable workspace.
ENV: RMCP_HOME (default ~/.rmcp), or --home DIR";

fn opt(a: &[String], k: &str) -> Option<String> { a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).cloned() }

pub fn status_json() -> J {
    let calls = fs::read_to_string(sys::dir().join("calls.jsonl")).unwrap_or_default();
    let mut recent: Vec<J> = calls.lines().rev().take(20).map(J::from).collect();
    recent.reverse();
    let running = proc::all().iter().filter(|s| s.st.lock().unwrap().exit.is_none()).count() as u64;
    obj! {"version" => env!("CARGO_PKG_VERSION"), "pid" => std::process::id() as u64, "uptime_s" => sys::now().saturating_sub(STARTED.load(Ordering::Relaxed)),
        "tool_calls" => tools::CALLS.load(Ordering::Relaxed), "running_processes" => running, "tunnels" => tunnel::status(), "recent" => recent}
}

fn pid_of(name: &str) -> Option<u32> {
    let pid: u32 = sys::read_trim(name)?.parse().ok()?;
    if !sys::alive(pid) { return None }
    // guard against a recycled pid
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let c = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let c = String::from_utf8_lossy(&c);
        if !c.contains("\0serve") && !c.contains("\0supervise") { return None }
    }
    if cfg!(windows) {
        let me = std::env::current_exe().ok()?.file_name()?.to_string_lossy().to_lowercase();
        let (_, o) = sys::run_timeout("tasklist", &["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"], 15).ok()?;
        if !o.to_lowercase().starts_with(&format!("\"{me}\"")) { return None }
    }
    Some(pid)
}

fn on_signals() {
    #[cfg(unix)]
    {
        extern "C" fn h(_: i32) { STOP.store(true, Ordering::SeqCst) }
        let f: extern "C" fn(i32) = h;
        unsafe { sys::signal(15, f as usize); sys::signal(2, f as usize); sys::signal(1, 1 /* SIG_IGN */); }
    }
}

fn tunnels(a: &[String]) -> Result<Vec<String>, String> {
    let list = opt(a, "--tunnel").unwrap_or_else(|| "none".into());
    list.split(',').map(str::trim).filter(|x| !x.is_empty() && *x != "none").map(|x| match x {
        "funnel" | "cloudflare" | "pinggy" | "localhostrun" => Ok(x.to_string()),
        _ => Err(format!("unknown tunnel: {x}")),
    }).collect()
}

fn serve(a: &[String]) -> Result<(), String> {
    if let Some(p) = pid_of("server.pid") { return Err(format!("already running (pid {p})")) }
    let port: u16 = opt(a, "--port").map(|p| p.parse().map_err(|_| "bad --port")).transpose()?.unwrap_or(8765);
    let _ = fs::remove_file(sys::dir().join("warnings"));
    let (listener, port, busy) = net::bind_next(port)?;
    if let Some(w) = busy {
        let msg = format!("WARNING: wanted port is busy, using {port} instead.\n{w}");
        sys::log(&msg);
        sys::append("warnings", &msg);
    }
    // clean up tunnels left behind by a crashed instance
    #[cfg(any(target_os = "linux", target_os = "android"))]
    for p in sys::read_trim("tunnel.pids").unwrap_or_default().split_whitespace() {
        let c = fs::read_to_string(format!("/proc/{p}/cmdline")).unwrap_or_default();
        if c.contains("127.0.0.1:") { if let Ok(p) = p.parse() { sys::kill_tree(p, true); } }
    }
    sys::write_private("server.pid", &std::process::id().to_string());
    sys::write_private("port", &port.to_string());
    sys::write_private("urls", "");
    sys::token();
    STARTED.store(sys::now(), Ordering::Relaxed);
    on_signals();
    let which = tunnels(a)?;
    let funnel_port: Option<u16> = opt(a, "--funnel-port").map(|p| p.parse().map_err(|_| "bad --funnel-port")).transpose()?;
    if funnel_port.map(|p| ![443, 8443, 10000].contains(&p)).unwrap_or(false) { return Err("--funnel-port must be 443, 8443 or 10000".into()) }
    let has = |n: &str| which.iter().any(|w| w == n);
    agents::set_shared(a.iter().any(|x| x == "--no-isolation"));
    let funnel_path = opt(a, "--funnel-path").map(|p| format!("/{}", p.trim_matches('/')));
    // Git Bash and friends rewrite a leading slash into a Windows path
    if funnel_path.as_deref().map(|p| p.contains(':') || p.contains(' ')).unwrap_or(false) { return Err("bad --funnel-path".into()) }
    // a killed instance may have left its funnel entry behind
    if !has("funnel") { tunnel::funnel_off(); }
    tunnel::start(tunnel::Cfg {
        port,
        cloudflare: has("cloudflare"),
        pinggy: has("pinggy"),
        funnel: has("funnel"),
        funnel_port,
        funnel_path,
        localhostrun: has("localhostrun"),
        cloudflared: opt(a, "--cloudflared"),
        cf_token: opt(a, "--cf-token").or_else(|| std::env::var("RMCP_CF_TOKEN").ok()),
        cf_url: opt(a, "--cf-url").map(|u| u.trim_end_matches('/').to_string()),
        pinggy_token: opt(a, "--pinggy-token").or_else(|| std::env::var("RMCP_PINGGY_TOKEN").ok()),
        on_url: opt(a, "--on-url"),
    });
    if let Some(wl) = sys::which("termux-wake-lock") { let _ = Command::new(wl).spawn().map(|mut c| c.wait()); }
    sys::log(&format!("server listening on 127.0.0.1:{port}"));
    eprintln!("listening on 127.0.0.1:{port}\nlocal URL: http://127.0.0.1:{port}/mcp/{}", sys::token());
    std::thread::spawn(move || http::serve(listener));
    sys::log(&privs::notice());
    eprintln!("{}", privs::notice());
    sshtun::restore();
    let rotate_every: u64 = opt(a, "--rotate-hours").and_then(|h| h.parse::<u64>().ok()).unwrap_or(0) * 3600;
    let mut last = sys::now();
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(300));
        if rotate_every > 0 && sys::now() - last >= rotate_every { sys::rotate(); last = sys::now(); }
    }
    sys::log("shutting down");
    tunnel::shutdown();
    sshtun::shutdown();
    modules::shutdown();
    proc::kill_all();
    std::thread::sleep(Duration::from_millis(500));
    for f in ["server.pid", "urls", "tunnel.pids"] { let _ = fs::remove_file(sys::dir().join(f)); }
    Ok(())
}

fn supervise(a: &[String]) -> Result<(), String> {
    sys::write_private("super.pid", &std::process::id().to_string());
    on_signals();
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut fails = 0u32;
    while !STOP.load(Ordering::SeqCst) {
        let start = sys::now();
        let _ = fs::remove_file(sys::dir().join("port"));
        let mut child = Command::new(&exe).arg("serve").args(a).stdin(Stdio::null()).spawn().map_err(|e| e.to_string())?;
        let (mut dead, mut checked) = (0, sys::now());
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                if !STOP.load(Ordering::SeqCst) { sys::log(&format!("server exited ({st}), restarting")) }
                break;
            }
            if STOP.load(Ordering::SeqCst) {
                #[cfg(unix)]
                unsafe { sys::kill(child.id() as i32, 15); }
                #[cfg(windows)]
                sys::kill_tree(child.id(), true);
                let _ = child.wait();
                break;
            }
            // a process can be alive but hung: ask it
            if sys::now() >= checked + 10 && sys::now() >= start + 20 {
                checked = sys::now();
                let ok = sys::read_trim("port").and_then(|p| p.parse().ok()).map(|p| net::probe(p, "/health", 8)).unwrap_or(false);
                dead = if ok { 0 } else { dead + 1 };
                if dead >= 3 {
                    sys::log("self-heal: server not answering, restarting it");
                    sys::kill_tree(child.id(), true);
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        // never give up: back off up to a minute
        fails = if sys::now() - start < 10 { (fails + 1).min(30) } else { 0 };
        for _ in 0..(1 + fails as u64 * 2) * 2 { if STOP.load(Ordering::SeqCst) { break } std::thread::sleep(Duration::from_millis(500)); }
    }
    let _ = fs::remove_file(sys::dir().join("super.pid"));
    Ok(())
}

fn start(a: &[String]) -> Result<(), String> {
    if let Some(p) = pid_of("super.pid").or_else(|| pid_of("server.pid")) { return Err(format!("already running (pid {p})")) }
    let log = fs::OpenOptions::new().create(true).append(true).open(sys::dir().join("server.log")).map_err(|e| e.to_string())?;
    let mut c = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    c.arg("supervise").args(a).stdin(Stdio::null()).stdout(Stdio::null()).stderr(log);
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        c.pre_exec(|| { sys::setsid(); Ok(()) });
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000 | 0x0000_0200); // no window, new process group
    }
    let want = tunnels(a)?.len();
    c.spawn().map_err(|e| e.to_string())?;
    for i in 0..60 {
        std::thread::sleep(Duration::from_millis(500));
        if pid_of("server.pid").is_none() { if i > 10 { return Err("failed to start, see `rmcp logs`".into()) } continue }
        if want == 0 || sys::read_trim("urls").map(|u| u.lines().count() >= want).unwrap_or(false) { break }
    }
    if let Some(w) = sys::read_trim("warnings") { println!("{w}\n") }
    print_urls();
    println!("{}", privs::notice());
    Ok(())
}

fn stop() {
    // on Windows there are no signals, so kill the whole tree
    let p = pid_of("super.pid").or_else(|| pid_of("server.pid"));
    let Some(p) = p else { tunnel::funnel_off(); println!("not running"); return };
    #[cfg(unix)]
    unsafe { sys::kill(p as i32, 15); }
    #[cfg(windows)]
    sys::kill_tree(p, true);
    for _ in 0..50 {
        if pid_of("super.pid").is_none() && pid_of("server.pid").is_none() { break }
        std::thread::sleep(Duration::from_millis(200));
    }
    // Windows kills the server outright, so remove the funnel entry from here too
    tunnel::funnel_off();
    println!("stopped");
}

fn print_urls() {
    let t = sys::token();
    let port = sys::read_trim("port").unwrap_or_else(|| "8765".into());
    let urls = sys::read_trim("urls").unwrap_or_default();
    for l in urls.lines() {
        if let Some((n, u)) = l.split_once(' ') { println!("[{n}]\n  MCP URL:   {u}/mcp/{t}\n  per agent: {u}/mcp/{t}?agent=NAME\n  dashboard: {u}/dash/{t}") }
    }
    if urls.is_empty() { println!("no public URL yet") }
    println!("[local]\n  MCP URL:   http://127.0.0.1:{port}/mcp/{t}\n  per agent: http://127.0.0.1:{port}/mcp/{t}?agent=NAME");
    println!("Give each agent its own NAME (claude, codex, ...) for a separate, resumable workspace.{}",
        if sys::config().str("isolation") == Some("off") { " Isolation is currently OFF." } else { "" });
}

fn follow(once: bool) {
    let files = ["server.log", "calls.jsonl"];
    let mut pos: Vec<u64> = files.iter().map(|f| fs::metadata(sys::dir().join(f)).map(|m| m.len()).unwrap_or(0).saturating_sub(4000)).collect();
    loop {
        for (i, f) in files.iter().enumerate() {
            let Ok(mut h) = fs::File::open(sys::dir().join(f)) else { continue };
            let len = h.metadata().map(|m| m.len()).unwrap_or(0);
            if len < pos[i] { pos[i] = 0 }
            if len == pos[i] { continue }
            let _ = h.seek(SeekFrom::Start(pos[i]));
            let mut b = Vec::new();
            let _ = h.read_to_end(&mut b);
            pos[i] += b.len() as u64;
            println!("--- {f}");
            print!("{}", String::from_utf8_lossy(&b));
        }
        if once { break }
        std::thread::sleep(Duration::from_millis(700));
    }
}

fn minutes(a: &[String]) -> u64 { opt(a, "--minutes").and_then(|m| m.parse().ok()).unwrap_or(60) }

fn autostart_cmd(a: &[String]) -> Result<(), String> {
    match a.first().map(String::as_str) {
        Some("on") => {
            let (boot, admin) = (a.iter().any(|x| x == "--boot"), a.iter().any(|x| x == "--admin"));
            let keep: Vec<String> = a[1..].iter().filter(|x| *x != "--boot" && *x != "--admin").cloned().collect();
            tunnels(&keep)?;
            println!("{}", autostart::on(&keep, boot, admin)?);
        }
        Some("off") => println!("{}", autostart::off()?),
        _ => println!("{}", autostart::status()),
    }
    Ok(())
}

fn module_cmd(a: &[String]) -> Result<String, String> {
    let name = a.get(1).map(String::as_str);
    match a.first().map(String::as_str) {
        Some("add") => {
            let cmd: Vec<String> = a.iter().position(|x| x == "--").map(|i| a[i + 1..].to_vec()).unwrap_or_default();
            modules::add(name.ok_or("name required")?, &cmd, opt(a, "--url").as_deref())
        }
        Some("remove") => modules::remove(name.ok_or("name required")?),
        Some("examples") => Ok(modules::EXAMPLES.into()),
        _ => Ok(modules::list()),
    }
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    // scheduled tasks cannot set environment variables, so accept --home; everything after `--` belongs to a module
    let end = a.iter().position(|x| x == "--").unwrap_or(a.len());
    if let Some(i) = a[..end].iter().position(|x| x == "--home") {
        if i + 1 < a.len() { std::env::set_var("RMCP_HOME", &a[i + 1]); a.drain(i..i + 2); }
    }
    let rest = a.get(1..).unwrap_or(&[]);
    let r = match a.first().map(String::as_str) {
        Some("serve") => serve(rest),
        Some("supervise") => supervise(rest),
        Some("start") => start(rest),
        Some("stop") => { stop(); Ok(()) }
        Some("restart") => { stop(); start(rest) }
        Some("status") => {
            match pid_of("server.pid") {
                Some(p) => { println!("running (pid {p})"); print_urls(); }
                None => println!("not running"),
            }
            Ok(())
        }
        Some("url") => { print_urls(); Ok(()) }
        Some("rotate") => { sys::rotate(); print_urls(); Ok(()) }
        Some("logs") => { follow(true); Ok(()) }
        Some("monitor") => { follow(false); Ok(()) }
        Some("install-boot") => autostart::on(rest, false, false).map(|m| println!("{m}")),
        Some("autostart") => autostart_cmd(rest),
        Some("elevate") => privs::elevate(minutes(rest)),
        Some("elevate-serve") => privs::serve_helper(minutes(rest)),
        Some("elevate-stop") => { privs::stop_helper(); println!("elevation revoked"); Ok(()) }
        Some("module") => module_cmd(rest).map(|m| println!("{m}")),
        Some("doctor") => { println!("{}", info::doctor()); Ok(()) }
        Some("isolation") => match rest.first().map(String::as_str) {
            Some(v @ ("on" | "off")) => { sys::set_config("isolation", J::from(v)); println!("isolation {v}"); Ok(()) }
            _ => { println!("isolation is {} (rmcp isolation on|off)", if agents::shared() { "off" } else { "on" }); Ok(()) }
        },
        Some("port") => rest.first().and_then(|p| p.parse().ok()).ok_or("usage: rmcp port <N>".to_string()).map(|p| println!("{}", net::describe(p))),
        _ => { println!("{HELP}"); Ok(()) }
    };
    if let Err(e) = r { eprintln!("error: {e}"); std::process::exit(1) }
}
