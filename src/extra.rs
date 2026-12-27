// Everyday helpers built on what the OS already ships. User text is passed through
// environment variables or argv, never spliced into a script.
use crate::json::J;
use crate::{agents, obj, sys};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn run(c: Command, secs: u64) -> Result<String, String> {
    match sys::run_cmd(c, Duration::from_secs(secs))? { (true, o) => Ok(o), (false, o) => Err(o) }
}
fn ps(script: &str, env: &[(&str, &str)], secs: u64) -> Result<String, String> {
    let mut c = Command::new("powershell");
    let s = format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}");
    c.args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &s]);
    for (k, v) in env { c.env(k, v); }
    run(c, secs)
}
fn tool(bins: &[(&str, &[&str])], secs: u64) -> Result<String, String> {
    for (b, a) in bins {
        if let Some(p) = sys::which(b) { let mut c = Command::new(p); c.args(*a); return run(c, secs) }
    }
    Err(format!("needs one of: {}", bins.iter().map(|b| b.0).collect::<Vec<_>>().join(", ")))
}
fn text(s: impl Into<String>) -> Result<Vec<J>, String> { Ok(vec![obj! {"type" => "text", "text" => s.into()}]) }
fn need<'a>(a: &'a J, k: &str) -> Result<&'a str, String> { a.str(k).filter(|s| !s.is_empty()).ok_or_else(|| format!("missing argument: {k}")) }

fn screenshot() -> Result<Vec<J>, String> {
    let f = sys::dir().join(format!("shot-{}.png", &sys::new_token()[..8]));
    let p = f.display().to_string();
    let r = if cfg!(windows) {
        ps("Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
            Add-Type -MemberDefinition '[DllImport(\"user32.dll\")] public static extern bool SetProcessDPIAware();' -Name D -Namespace W; [W.D]::SetProcessDPIAware() | Out-Null; \
            $r=[Windows.Forms.SystemInformation]::VirtualScreen; $b=New-Object Drawing.Bitmap $r.Width,$r.Height; $g=[Drawing.Graphics]::FromImage($b); \
            $g.CopyFromScreen($r.Location,[Drawing.Point]::Empty,$r.Size); $b.Save($env:RMCP_OUT)", &[("RMCP_OUT", &p)], 60)
    } else if cfg!(target_os = "macos") { tool(&[("screencapture", &["-x", &p])], 30) }
        else { tool(&[("screencap", &["-p", &p]), ("grim", &[&p]), ("scrot", &[&p]), ("import", &["-window", "root", &p])], 30) };
    let data = std::fs::read(&f);
    let _ = std::fs::remove_file(&f);
    match (r, data) {
        (Ok(_), Ok(d)) if !d.is_empty() => Ok(vec![obj! {"type" => "image", "data" => sys::b64(&d), "mimeType" => "image/png"}]),
        (r, _) => Err(format!("screenshot failed: needs a logged-in, unlocked desktop session (not a boot task or minimized RDP). {}", r.err().unwrap_or_default())),
    }
}

fn clipboard(a: &J) -> Result<Vec<J>, String> {
    match a.str("text") {
        Some(t) => {
            if cfg!(windows) { ps("Set-Clipboard -Value $env:RMCP_TEXT", &[("RMCP_TEXT", t)], 20)?; }
            else {
                let (bin, args): (&str, &[&str]) = [("pbcopy", &[][..]), ("wl-copy", &[][..]), ("xclip", &["-selection", "clipboard"][..]), ("termux-clipboard-set", &[][..])]
                    .into_iter().find(|b| sys::which(b.0).is_some()).ok_or("no clipboard tool (wl-copy, xclip, termux-clipboard-set)")?;
                let mut c = Command::new(bin);
                c.args(args);
                sys::run_input(c, t, Duration::from_secs(10))?;
            }
            text("clipboard set")
        }
        None => text(if cfg!(windows) { ps("Get-Clipboard -Raw", &[], 20)? } else { tool(&[("pbpaste", &[]), ("wl-paste", &[]), ("xclip", &["-selection", "clipboard", "-o"]), ("termux-clipboard-get", &[])], 10)? }),
    }
}

fn net_check(a: &J) -> Result<Vec<J>, String> {
    let host = need(a, "host")?;
    let port = a.num("port").unwrap_or(443.0) as u16;
    let t = Instant::now();
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("DNS failed for {host}: {e}"))?.collect();
    let mut out = format!("DNS {host}: {} ({} ms)\n", addrs.iter().map(|x| x.ip().to_string()).collect::<Vec<_>>().join(", "), t.elapsed().as_millis());
    for x in addrs.iter().take(4) {
        let t = Instant::now();
        match TcpStream::connect_timeout(x, Duration::from_secs(5)) {
            Ok(_) => out.push_str(&format!("TCP {x}: open ({} ms)\n", t.elapsed().as_millis())),
            Err(e) => out.push_str(&format!("TCP {x}: {e}\n")),
        }
    }
    text(out)
}

fn http_request(a: &J) -> Result<Vec<J>, String> {
    let url = need(a, "url")?;
    if !url.starts_with("http://") && !url.starts_with("https://") { return Err("only http(s)".into()) }
    let method = a.str("method").unwrap_or("GET").to_ascii_uppercase();
    if !method.chars().all(|c| c.is_ascii_uppercase()) { return Err("bad method".into()) }
    let mut c = Command::new("curl");
    c.args(["-sS", "-i", "--max-time", "60", "--max-filesize", "4000000"]);
    if method == "HEAD" { c.arg("-I"); } else { c.args(["-X", &method]); }
    if let Some(J::Arr(h)) = a.get("headers") { for x in h { if let J::Str(s) = x { if !s.starts_with('@') { c.args(["-H", s]); } } } }
    if let Some(b) = a.str("body") { c.args(["--data-raw", b]); }
    c.args(["--url", url]);
    text(run(c, 70)?.chars().take(100_000).collect::<String>())
}

fn wait_for(a: &J) -> Result<Vec<J>, String> {
    let limit = Duration::from_millis((a.num("timeout_ms").unwrap_or(30000.0) as u64).min(110_000));
    let port = a.num("port").map(|p| p as u16);
    let path = a.str("path").map(agents::path);
    let pid = a.num("pid").map(|p| p as u32);
    if port.is_none() && path.is_none() && pid.is_none() { return Err("give port, path or pid (pid waits for exit)".into()) }
    let t = Instant::now();
    loop {
        let ok = port.map(|p| TcpStream::connect_timeout(&([127, 0, 0, 1], p).into(), Duration::from_millis(500)).is_ok()).unwrap_or(true)
            && path.as_ref().map(|p| p.exists()).unwrap_or(true) && pid.map(|p| !sys::alive(p)).unwrap_or(true);
        if ok { return text(format!("condition met after {} ms", t.elapsed().as_millis())) }
        if t.elapsed() >= limit { return Err("timed out waiting".into()) }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn archive(a: &J) -> Result<Vec<J>, String> {
    let file = agents::path(need(a, "archive")?);
    let mut c = Command::new("tar");
    match need(a, "action")? {
        "list" => { c.arg("-tf").arg(&file); }
        "extract" => {
            let d = a.str("path").map(agents::path).unwrap_or_else(agents::cwd);
            std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
            c.arg("-xf").arg(&file).arg("-C").arg(d);
        }
        "create" => {
            let src = agents::path(need(a, "path")?);
            let name = src.file_name().ok_or("bad source path")?;
            // -a picks the format from the extension (zip works with the Windows and macOS tar)
            c.arg("-a").arg("-cf").arg(&file).arg("-C").arg(src.parent().unwrap_or(Path::new("."))).arg("--").arg(name);
        }
        _ => return Err("action: create, extract or list".into()),
    }
    let out = run(c, 600)?;
    text(if out.trim().is_empty() { "done".into() } else { out.chars().take(50_000).collect::<String>() })
}

fn size(p: &Path, end: Instant, partial: &mut bool) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
    if !m.is_dir() { return m.len() }
    if Instant::now() > end { *partial = true; return 0 }
    std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| size(&e.path(), end, partial)).sum()
}
fn disk_usage(a: &J) -> Result<Vec<J>, String> {
    let root = a.str("path").map(agents::path).unwrap_or_else(agents::cwd);
    let (end, mut partial) = (Instant::now() + Duration::from_secs(60), false);
    let mut v: Vec<(u64, String)> = std::fs::read_dir(&root).map_err(|e| e.to_string())?.flatten()
        .map(|e| (size(&e.path(), end, &mut partial), e.file_name().to_string_lossy().into_owned())).collect();
    v.sort_by(|x, y| y.0.cmp(&x.0));
    let total: u64 = v.iter().map(|x| x.0).sum();
    let rows: String = v.iter().take(a.num("top").unwrap_or(20.0) as usize).map(|(s, n)| format!("{:>10.1} MB  {n}\n", *s as f64 / 1048576.0)).collect();
    text(format!("{}: {:.1} MB{}\n{rows}", root.display(), total as f64 / 1048576.0, if partial { " (partial: stopped after 60s)" } else { "" }))
}

fn service(a: &J) -> Result<Vec<J>, String> {
    let action = need(a, "action")?;
    if !["list", "status", "start", "stop", "restart"].contains(&action) { return Err("action: list, status, start, stop, restart".into()) }
    let name = if action == "list" { "" } else { need(a, "name")? };
    if name.starts_with('-') || !name.chars().all(|c| c.is_alphanumeric() || " _-.@$".contains(c)) { return Err("bad service name".into()) }
    if cfg!(windows) {
        let s = match action {
            "list" => "Get-Service | sort Status,Name | ft Status,Name,DisplayName -auto | Out-String -Width 200",
            "status" => "Get-Service -Name $env:RMCP_SVC | fl Name,DisplayName,Status,StartType",
            "start" => "Start-Service -Name $env:RMCP_SVC; (Get-Service -Name $env:RMCP_SVC).Status",
            "stop" => "Stop-Service -Name $env:RMCP_SVC; (Get-Service -Name $env:RMCP_SVC).Status",
            _ => "Restart-Service -Name $env:RMCP_SVC; (Get-Service -Name $env:RMCP_SVC).Status",
        };
        return text(ps(s, &[("RMCP_SVC", name)], 90)?);
    }
    let mut c = Command::new("systemctl");
    if action == "list" { c.args(["list-units", "--type=service", "--all", "--no-pager"]); } else { c.args([action, "--no-pager", "--", name]); }
    let o = run(c, 90)?;
    text(if o.trim().is_empty() { "done".into() } else { o })
}

fn notify(a: &J) -> Result<Vec<J>, String> {
    let m = need(a, "message")?.chars().take(500).collect::<String>();
    if cfg!(windows) { let mut c = Command::new("msg"); c.args(["*", "/TIME:60"]); sys::run_input(c, &m, Duration::from_secs(15)).and_then(|(ok, o)| if ok { Ok(()) } else { Err(o) })?; }
    else {
        let bin = ["notify-send", "termux-notification"].into_iter().find(|b| sys::which(b).is_some()).ok_or("needs notify-send or termux-notification")?;
        let mut c = Command::new(bin);
        if bin == "notify-send" { c.args(["rmcp", &m]); } else { c.args(["--content", &m]); }
        run(c, 15)?;
    }
    text("notification shown")
}

pub const NAMES: &[&str] = &["screenshot", "clipboard", "net_check", "http_request", "wait_for", "archive", "disk_usage", "service_control", "notify_user"];

pub fn call(name: &str, a: &J) -> Result<Vec<J>, String> {
    match name {
        "screenshot" => screenshot(),
        "clipboard" => clipboard(a),
        "net_check" => net_check(a),
        "http_request" => http_request(a),
        "wait_for" => wait_for(a),
        "archive" => archive(a),
        "disk_usage" => disk_usage(a),
        "service_control" => service(a),
        _ => notify(a),
    }
}
