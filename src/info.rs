// Deep system inventory, using only what the OS ships with
use crate::sys;
use std::time::Duration;

const WIN: &[(&str, &str)] = &[
    ("os", "Get-CimInstance Win32_OperatingSystem | fl Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,FreePhysicalMemory,TotalVisibleMemorySize,SystemDrive,Locale"),
    ("hardware", "Get-CimInstance Win32_ComputerSystem | fl Manufacturer,Model,SystemType,TotalPhysicalMemory,NumberOfLogicalProcessors,Domain,HypervisorPresent; Get-CimInstance Win32_BIOS | fl Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber; Get-CimInstance Win32_BaseBoard | fl Manufacturer,Product,Version"),
    ("cpu", "Get-CimInstance Win32_Processor | fl Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,CurrentClockSpeed,LoadPercentage,L2CacheSize,L3CacheSize,VirtualizationFirmwareEnabled"),
    ("memory", "Get-CimInstance Win32_PhysicalMemory | ft BankLabel,Capacity,Speed,Manufacturer,PartNumber -auto; Get-CimInstance Win32_PageFileUsage | ft Name,AllocatedBaseSize,CurrentUsage -auto"),
    ("gpu", "Get-CimInstance Win32_VideoController | fl Name,DriverVersion,DriverDate,AdapterRAM,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate,Status"),
    ("disk", "Get-CimInstance Win32_DiskDrive | ft Index,Model,InterfaceType,Size,Partitions,Status -auto; Get-CimInstance Win32_LogicalDisk | ft DeviceID,FileSystem,Size,FreeSpace,VolumeName -auto"),
    ("network", "Get-NetAdapter | ft Name,InterfaceDescription,Status,LinkSpeed,MacAddress -auto; Get-NetIPAddress -AddressFamily IPv4 | ft InterfaceAlias,IPAddress,PrefixLength -auto; Get-DnsClientServerAddress -AddressFamily IPv4 | ft InterfaceAlias,ServerAddresses -auto; Get-NetRoute -DestinationPrefix 0.0.0.0/0 | ft InterfaceAlias,NextHop -auto"),
    ("ports", "Get-NetTCPConnection -State Listen | sort LocalPort | select LocalAddress,LocalPort,OwningProcess,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ea 0).ProcessName}} | ft -auto"),
    ("processes", "Get-Process | sort WorkingSet64 -Descending | select -First 25 Id,ProcessName,@{n='MB';e={[int]($_.WorkingSet64/1MB)}},CPU | ft -auto"),
    ("services", "Get-Service | ?{$_.Status -eq 'Running'} | ft Name,DisplayName -auto; 'Automatic but stopped:'; Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State<>'Running'\" | ft Name,State,ExitCode -auto"),
    ("drivers", "'Devices with problems:'; Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode<>0' | ft Name,ConfigManagerErrorCode,DeviceID -auto; 'Third party drivers:'; Get-CimInstance Win32_PnPSignedDriver | ?{$_.DriverProviderName -and $_.DriverProviderName -ne 'Microsoft'} | ft DeviceName,DriverVersion,DriverProviderName,InfName -auto"),
    ("usb", "Get-PnpDevice -PresentOnly | ?{$_.InstanceId -like 'USB*'} | ft Status,Class,FriendlyName,InstanceId -auto"),
    ("software", "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ea 0 | ?{$_.DisplayName} | sort DisplayName | ft DisplayName,DisplayVersion -auto; Get-HotFix | sort InstalledOn -Descending | select -First 10 | ft HotFixID,InstalledOn -auto"),
    ("startup", "Get-CimInstance Win32_StartupCommand | ft Name,Command,Location -auto"),
    ("errors", "Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddDays(-2)} -MaxEvents 20 -ea 0 | ft TimeCreated,Id,ProviderName,@{n='Msg';e={\"$($_.Message)\".Split(\"`n\")[0]}} -wrap"),
    ("battery", "Get-CimInstance Win32_Battery | fl EstimatedChargeRemaining,BatteryStatus,Name"),
    ("security", "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ea 0 | ft displayName -auto; Get-NetFirewallProfile | ft Name,Enabled -auto; bcdedit /enum '{current}' 2>&1 | Select-String 'testsigning|nointegritychecks'"),
];

const UNIX: &[(&str, &str)] = &[
    ("os", "uname -a; cat /etc/os-release 2>/dev/null; uptime; getprop ro.build.version.release 2>/dev/null; getprop ro.product.model 2>/dev/null; sw_vers 2>/dev/null"),
    ("hardware", "cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/bios_version 2>/dev/null; cat /proc/device-tree/model 2>/dev/null; echo; systemd-detect-virt 2>/dev/null"),
    ("cpu", "lscpu 2>/dev/null || head -40 /proc/cpuinfo || sysctl -n machdep.cpu.brand_string; cat /proc/loadavg 2>/dev/null"),
    ("memory", "free -h 2>/dev/null; head -25 /proc/meminfo 2>/dev/null; swapon --show 2>/dev/null"),
    ("gpu", "lspci 2>/dev/null | grep -Ei 'vga|3d|display'; ls /dev/dri 2>/dev/null; nvidia-smi 2>/dev/null"),
    ("disk", "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL 2>/dev/null; df -h 2>/dev/null"),
    ("network", "ip -br addr 2>/dev/null || ifconfig; ip route 2>/dev/null; cat /etc/resolv.conf 2>/dev/null"),
    ("ports", "ss -ltnup 2>/dev/null || netstat -ltnup 2>/dev/null || lsof -nP -iTCP -sTCP:LISTEN"),
    ("processes", "ps -A -o pid,user,rss,pcpu,args --sort=-rss 2>/dev/null | head -26 || ps -A | head -26"),
    ("services", "systemctl --failed --no-pager 2>/dev/null; systemctl list-units --type=service --state=running --no-pager 2>/dev/null"),
    ("drivers", "lsmod 2>/dev/null; dmesg --level=err,crit 2>/dev/null | tail -20"),
    ("usb", "lsusb 2>/dev/null"),
    ("software", "(dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null || rpm -qa 2>/dev/null || apk info -v 2>/dev/null || pm list packages 2>/dev/null) | head -500"),
    ("startup", "systemctl list-unit-files --state=enabled --no-pager 2>/dev/null; crontab -l 2>/dev/null"),
    ("errors", "journalctl -p 3 -n 20 --no-pager 2>/dev/null"),
    ("battery", "cat /sys/class/power_supply/*/capacity /sys/class/power_supply/*/status 2>/dev/null; cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null"),
    ("security", "id; sestatus 2>/dev/null; getenforce 2>/dev/null; ufw status 2>/dev/null"),
];

pub fn names() -> Vec<&'static str> { (if cfg!(windows) { WIN } else { UNIX }).iter().map(|s| s.0).collect() }

/// `want`: comma separated section names, "all", or "" for the quick summary.
pub fn collect(want: &str) -> String {
    let table = if cfg!(windows) { WIN } else { UNIX };
    let want = if want.is_empty() { "os,hardware,cpu,memory,disk,network" } else { want };
    let picked: Vec<(&str, &str)> = table.iter().filter(|(n, _)| want == "all" || want.split(',').any(|w| w.trim() == *n)).copied().collect();
    if picked.is_empty() { return format!("unknown section; available: all, {}", names().join(", ")) }
    let handles: Vec<_> = picked.into_iter().map(|(n, script)| (n, std::thread::spawn(move || {
        let r = if cfg!(windows) {
            let s = format!("$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; & {{ {script} }} | Out-String -Width 220");
            sys::run_timeout("powershell", &["-NoProfile", "-NonInteractive", "-Command", &s], 90)
        } else {
            let mut c = std::process::Command::new(if cfg!(target_os = "android") { "/system/bin/sh" } else { "sh" });
            c.args(["-c", script]);
            sys::run_cmd(c, Duration::from_secs(60))
        };
        let body = r.map(|(_, o)| o).unwrap_or_else(|e| e);
        body.chars().take(20_000).collect::<String>()
    }))).collect();
    handles.into_iter().map(|(n, h)| format!("===== {n} =====\n{}\n", h.join().unwrap_or_default().trim())).collect()
}

/// Health check of rmcp's own prerequisites, each problem with its fix.
pub fn doctor() -> String {
    let mut o = Vec::new();
    let mut ck = |ok: bool, what: String, fix: &str| o.push(if ok { format!("[ok]   {what}") } else { format!("[warn] {what}\n       fix: {fix}") });
    ck(true, format!("rmcp {} on {} {}, data in {}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, sys::dir().display()), "");
    ck(crate::tunnel::online(), "internet reachable".into(), "check the network connection / DNS");
    let port: u16 = sys::read_trim("port").and_then(|p| p.parse().ok()).unwrap_or(8765);
    let up = crate::net::probe(port, "/health", 3);
    ck(up, if up { format!("server answering on 127.0.0.1:{port}") } else { crate::net::describe(port) }, "rmcp start");
    ck(sys::which("ssh").is_some(), "ssh client (ssh tunnels, pinggy, localhost.run)".into(), if cfg!(windows) { "Settings > Optional features > OpenSSH Client" } else { "install openssh" });
    ck(sys::which("curl").is_some(), "curl (fetch_url, http modules, downloads)".into(), "install curl");
    ck(crate::tunnel::tailscale_bin().is_some(), "tailscale (only for --tunnel funnel)".into(), "https://tailscale.com/download");
    ck(crate::tunnel::find_cloudflared().is_some(), "cloudflared (only for --tunnel cloudflare)".into(), "nothing to do: it is downloaded on first use");
    ck(!crate::privs::is_admin(), crate::privs::notice(), "run as a normal user and use `rmcp elevate` when needed");
    let a = crate::autostart::status();
    ck(a.contains("ON"), a, "rmcp autostart on [same options as start]");
    o.join("\n")
}
