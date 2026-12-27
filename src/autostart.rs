// Start on boot / login: Task Scheduler, systemd, launchd, cron or Termux:Boot
use crate::{privs, sys};
use std::fs;
use std::path::PathBuf;

const TASK: &str = "rmcp";

fn run(bin: &str, args: &[&str]) -> Result<String, String> {
    match sys::run_timeout(bin, args, 60)? { (true, o) => Ok(o), (false, o) => Err(format!("{bin} failed: {}", o.trim())) }
}
fn ps(script: &str) -> Result<String, String> { run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &format!("$ErrorActionPreference='Stop'; {script}")]) }
fn exe() -> Result<PathBuf, String> { std::env::current_exe().map_err(|e| e.to_string()) }
fn android() -> bool { cfg!(target_os = "android") || std::env::var("PREFIX").map(|p| p.contains("com.termux")).unwrap_or(false) }
fn sq(s: &str) -> String { format!("'{}'", s.replace('\'', "'\\''")) }

/// `args` are the `start` options to reuse; `boot` = start without anyone logging in.
pub fn on(args: &[String], boot: bool, admin: bool) -> Result<String, String> {
    let exe = exe()?.display().to_string();
    let home = sys::dir().display().to_string();
    let mut all: Vec<String> = args.to_vec();
    all.extend(["--home".into(), home.clone()]);
    if cfg!(windows) {
        if (boot || admin) && !privs::is_admin() { return Err("--boot and --admin need an elevated (Run as administrator) terminal".into()) }
        let line = all.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" ");
        let q = |s: &str| s.replace('\'', "''");
        let trigger = if boot { "New-ScheduledTaskTrigger -AtStartup" } else { "New-ScheduledTaskTrigger -AtLogOn -User $u" };
        // S4U runs hidden without a stored password; it can only be registered by an admin
        let (verb, logon) = if privs::is_admin() { ("supervise", "S4U") } else { ("start", "Interactive") };
        let level = if admin { "Highest" } else { "Limited" };
        ps(&format!("$u=[Security.Principal.WindowsIdentity]::GetCurrent().Name; \
            $a=New-ScheduledTaskAction -Execute '{}' -Argument '{verb} {}'; $t={trigger}; \
            $p=New-ScheduledTaskPrincipal -UserId $u -LogonType {logon} -RunLevel {level}; \
            $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable; \
            Register-ScheduledTask -TaskName {TASK} -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null", q(&exe), q(&line)))?;
        return Ok(format!("scheduled task '{TASK}' created ({})", if boot { "at boot" } else { "at logon" }));
    }
    let line = std::iter::once(exe.as_str()).chain(["supervise"]).chain(all.iter().map(String::as_str)).map(sq).collect::<Vec<_>>().join(" ");
    let write = |p: PathBuf, body: String| -> Result<(), String> {
        fs::create_dir_all(p.parent().ok_or("bad path")?).map_err(|e| e.to_string())?;
        fs::write(&p, body).map_err(|e| format!("{}: {e}", p.display()))
    };
    if android() {
        let p = sys::home().join(".termux/boot/rmcp");
        write(p.clone(), format!("#!/data/data/com.termux/files/usr/bin/sh\ntermux-wake-lock\n{line}\n"))?;
        run("chmod", &["700", &p.display().to_string()])?;
        return Ok(format!("installed {} (needs the Termux:Boot app)", p.display()));
    }
    if cfg!(target_os = "macos") {
        let x = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;");
        let items: String = std::iter::once(exe.as_str()).chain(["supervise"]).chain(all.iter().map(String::as_str)).map(|a| format!("<string>{}</string>", x(a))).collect();
        let p = sys::home().join("Library/LaunchAgents/rmcp.plist");
        write(p.clone(), format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>rmcp</string><key>ProgramArguments</key><array>{items}</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>"))?;
        run("launchctl", &["load", "-w", &p.display().to_string()])?;
        return Ok("LaunchAgent installed (starts at login)".into());
    }
    if std::path::Path::new("/run/systemd/system").exists() {
        let root = privs::is_admin();
        let p = if root { PathBuf::from("/etc/systemd/system/rmcp.service") } else { sys::home().join(".config/systemd/user/rmcp.service") };
        let unit_line = std::iter::once(exe.as_str()).chain(["supervise"]).chain(all.iter().map(String::as_str))
            .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))).collect::<Vec<_>>().join(" ");
        write(p, format!("[Unit]\nDescription=rmcp remote MCP server\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart={unit_line}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy={}\n", if root { "multi-user.target" } else { "default.target" }))?;
        let scope: &[&str] = if root { &[] } else { &["--user"] };
        run("systemctl", &[scope, &["daemon-reload"]].concat())?;
        run("systemctl", &[scope, &["enable", "rmcp"]].concat())?;
        let mut msg = "systemd service enabled".to_string();
        if boot && !root {
            match run("loginctl", &["enable-linger"]) { Ok(_) => msg.push_str(" (starts at boot)"), Err(_) => msg.push_str(". For start without login run: sudo loginctl enable-linger $USER") }
        }
        return Ok(msg);
    }
    if sys::which("crontab").is_none() { return Err("no systemd or crontab here; add the start command to your init system by hand".into()) }
    let cur = run("crontab", &["-l"]).unwrap_or_default();
    let keep: String = cur.lines().filter(|l| !l.ends_with("# rmcp")).map(|l| format!("{l}\n")).collect();
    let tmp = sys::dir().join("crontab.new");
    fs::write(&tmp, format!("{keep}@reboot {} >/dev/null 2>&1 & # rmcp\n", line.replace('%', "\\%"))).map_err(|e| e.to_string())?;
    run("crontab", &[&tmp.display().to_string()])?;
    let _ = fs::remove_file(tmp);
    Ok("crontab @reboot entry added".into())
}

pub fn off() -> Result<String, String> {
    if cfg!(windows) { ps(&format!("Unregister-ScheduledTask -TaskName {TASK} -Confirm:$false"))?; return Ok("scheduled task removed".into()) }
    let mut done = Vec::new();
    if fs::remove_file(sys::home().join(".termux/boot/rmcp")).is_ok() { done.push("Termux:Boot") }
    let plist = sys::home().join("Library/LaunchAgents/rmcp.plist");
    if plist.exists() { let _ = run("launchctl", &["unload", "-w", &plist.display().to_string()]); let _ = fs::remove_file(plist); done.push("LaunchAgent") }
    for (p, scope) in [(PathBuf::from("/etc/systemd/system/rmcp.service"), &[][..]), (sys::home().join(".config/systemd/user/rmcp.service"), &["--user"][..])] {
        if !p.exists() { continue }
        let _ = run("systemctl", &[scope, &["disable", "rmcp"]].concat());
        if fs::remove_file(p).is_ok() { done.push("systemd") }
    }
    if let Ok(cur) = run("crontab", &["-l"]) {
        if cur.contains("# rmcp") {
            let tmp = sys::dir().join("crontab.new");
            let keep: String = cur.lines().filter(|l| !l.ends_with("# rmcp")).map(|l| format!("{l}\n")).collect();
            if fs::write(&tmp, keep).is_ok() && run("crontab", &[&tmp.display().to_string()]).is_ok() { done.push("crontab") }
            let _ = fs::remove_file(tmp);
        }
    }
    Ok(if done.is_empty() { "autostart was not installed".into() } else { format!("removed: {}", done.join(", ")) })
}

pub fn status() -> String {
    let on = if cfg!(windows) { ps(&format!("(Get-ScheduledTask -TaskName {TASK}).State")).map(|s| format!("scheduled task: {}", s.trim())).ok() }
        else {
            [sys::home().join(".termux/boot/rmcp"), sys::home().join("Library/LaunchAgents/rmcp.plist"), PathBuf::from("/etc/systemd/system/rmcp.service"), sys::home().join(".config/systemd/user/rmcp.service")]
                .iter().find(|p| p.exists()).map(|p| p.display().to_string())
                .or_else(|| run("crontab", &["-l"]).ok().filter(|c| c.contains("# rmcp")).map(|_| "crontab".into()))
        };
    on.map(|s| format!("autostart ON ({s})")).unwrap_or_else(|| "autostart OFF".into())
}
