// Privilege detection and an opt-in elevated helper.
// Elevation always needs a person: they run `rmcp elevate` and approve UAC / sudo themselves.
use crate::json::J;
use crate::{obj, sys};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(unix)]
extern "C" { fn geteuid() -> u32; }

pub fn is_admin() -> bool {
    static A: OnceLock<bool> = OnceLock::new();
    *A.get_or_init(|| {
        #[cfg(unix)]
        { unsafe { geteuid() == 0 } }
        #[cfg(windows)]
        { sys::run_timeout("fltmc", &[], 10).map(|(ok, _)| ok).unwrap_or(false) }
    })
}

pub fn notice() -> String {
    if is_admin() { "WARNING: rmcp is running with admin/root rights; every connected agent gets them".into() }
    else { "NOTICE: running as a normal user. For admin commands run `rmcp elevate` on this machine (no restart needed)".into() }
}

fn broker() -> Option<(u16, String, u64)> {
    let j = J::parse(&sys::read_trim("elevated.json")?)?;
    let exp = j.num("expires")? as u64;
    if sys::now() >= exp { return None }
    Some((j.num("port")? as u16, j.str("secret")?.to_string(), exp))
}

fn sudo_nopass() -> bool { cfg!(unix) && sys::run_timeout("sudo", &["-n", "true"], 5).map(|(ok, _)| ok).unwrap_or(false) }

pub fn status() -> J {
    let method = if is_admin() { "server is already elevated" } else if broker().is_some() { "elevated helper" }
        else if sudo_nopass() { "passwordless sudo" } else { "none: run `rmcp elevate` on the machine" };
    obj! {"server_is_admin" => is_admin(), "elevated_via" => method,
        "helper_expires" => broker().map(|b| sys::iso(b.2)).unwrap_or_default(), "notice" => notice()}
}

pub fn run_elevated(command: &str, cwd: &str, ms: u64) -> Result<String, String> {
    let ms = ms.clamp(1000, 600_000);
    if !is_admin() {
        if let Some((port, secret, _)) = broker() {
            let mut c = TcpStream::connect(("127.0.0.1", port)).map_err(|_| "elevated helper is gone; run `rmcp elevate` again")?;
            c.set_read_timeout(Some(Duration::from_millis(ms + 5000))).ok();
            let req = obj! {"command" => command, "cwd" => cwd, "timeout_ms" => ms};
            write!(c, "{secret}\n{}\n", req.dump()).map_err(|e| e.to_string())?;
            let mut s = String::new();
            c.read_to_string(&mut s).map_err(|e| e.to_string())?;
            return Ok(s);
        }
        if !sudo_nopass() {
            return Err("not elevated. On the machine run `rmcp elevate` (approve the UAC/sudo prompt), then retry; no server restart needed".into());
        }
        return exec("sudo", &["-n", "sh", "-c", command], cwd, ms);
    }
    let shell = sys::default_shell();
    let c = crate::proc::shell_command(command, &shell);
    collect(c, cwd, ms)
}

fn exec(bin: &str, args: &[&str], cwd: &str, ms: u64) -> Result<String, String> {
    let mut c = Command::new(bin);
    c.args(args);
    collect(c, cwd, ms)
}
fn collect(mut c: Command, cwd: &str, ms: u64) -> Result<String, String> {
    if !cwd.is_empty() { c.current_dir(cwd); }
    let (ok, o) = sys::run_cmd(c, Duration::from_millis(ms))?;
    Ok(format!("exit {}\n{o}", if ok { "ok" } else { "failed" }))
}

/// Run by the person at the machine. Relaunches through UAC / sudo when needed.
pub fn elevate(minutes: u64) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let home = sys::dir().display().to_string();
    if is_admin() { return serve_helper(minutes) }
    println!("this gives rmcp agents admin rights for {minutes} minutes (stop earlier with: rmcp elevate-stop)");
    if cfg!(windows) {
        let q = |s: &str| s.replace('\'', "''");
        let ps = format!("Start-Process -FilePath '{}' -ArgumentList 'elevate-serve --minutes {minutes} --home \"{}\"' -Verb RunAs -WindowStyle Minimized",
            q(&exe.display().to_string()), q(&home));
        let st = Command::new("powershell").args(["-NoProfile", "-Command", &ps]).status().map_err(|e| e.to_string())?;
        if !st.success() { return Err("elevation was cancelled".into()) }
        println!("elevated helper started (keep its window open)");
        Ok(())
    } else {
        let st = Command::new("sudo").arg(exe).args(["elevate-serve", "--minutes", &minutes.to_string(), "--home", &home]).status().map_err(|e| e.to_string())?;
        if st.success() { Ok(()) } else { Err("sudo failed".into()) }
    }
}

pub fn stop_helper() {
    if let Some((port, secret, _)) = broker() {
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) { let _ = write!(c, "{secret}\nstop\n"); }
    }
    let _ = fs::remove_file(sys::dir().join("elevated.json"));
}

pub fn serve_helper(minutes: u64) -> Result<(), String> {
    if !is_admin() { return Err("helper must run elevated".into()) }
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let secret = sys::new_token();
    let minutes = minutes.clamp(1, 24 * 60);
    let exp = sys::now() + minutes * 60;
    let path = sys::dir().join("elevated.json");
    let _ = fs::remove_file(&path);
    sys::write_private("elevated.json", &obj!{"port" => l.local_addr().map_err(|e| e.to_string())?.port() as u64, "secret" => secret.as_str(), "expires" => exp}.dump());
    // under sudo the file must stay readable by the user who runs the server
    #[cfg(unix)]
    if let Some(uid) = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()) {
        let _ = std::os::unix::fs::chown(&path, Some(uid), None);
    }
    println!("elevated helper active until {}. Close this window or press Ctrl+C to revoke.", sys::iso(exp));
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    while sys::now() < exp && path.exists() {
        let Ok((c, _)) = l.accept() else { std::thread::sleep(Duration::from_millis(100)); continue };
        c.set_nonblocking(false).ok();
        c.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let Ok(mut w) = c.try_clone() else { continue };
        let mut r = BufReader::new(c.take(1 << 20));
        let (mut given, mut req) = (String::new(), String::new());
        if r.read_line(&mut given).is_err() || !sys::ct_eq(given.trim(), &secret) || r.read_line(&mut req).is_err() { continue }
        if req.trim() == "stop" { break }
        let Some(j) = J::parse(req.trim()) else { continue };
        let cmd = j.str("command").unwrap_or("").to_string();
        let cwd = j.str("cwd").unwrap_or("").to_string();
        let ms = j.num("timeout_ms").unwrap_or(30000.0) as u64;
        println!("{} elevated: {cmd}", sys::iso(sys::now()));
        sys::log(&format!("elevated command: {cmd}"));
        std::thread::spawn(move || {
            let res = collect(crate::proc::shell_command(&cmd, &sys::default_shell()), &cwd, ms).unwrap_or_else(|e| e);
            let _ = w.write_all(res.as_bytes());
        });
    }
    let _ = fs::remove_file(&path);
    println!("elevation ended");
    Ok(())
}
