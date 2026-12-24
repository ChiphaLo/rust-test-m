//! cli.go, cli_server.go, cli_script.go, cli_misc.go

use std::io::Write;

use base64::Engine;

use crate::config::{self, build, gcfg, set_gcfg, GlobalConfig, LOGO};
use crate::flags::FlagSet;
use crate::log::{self, Level};

fn cmd_name() -> String {
    let a0 = std::env::args().next().unwrap_or_else(|| "miaospeed".into());
    let t = a0.trim_end_matches('/');
    match t.rfind('/') {
        Some(i) => t[i + 1..].to_string(),
        None => {
            if t.is_empty() {
                ".".into()
            } else {
                t.to_string()
            }
        }
    }
}

fn args() -> Vec<String> {
    std::env::args().collect()
}

/// The value of the last of `names` given on the command line (Go: several
/// flags bound to the same variable).
fn last_of(argv: &[String], fs: &FlagSet, names: &[&str]) -> String {
    let mut best: Option<(usize, String)> = None;
    for (i, a) in argv.iter().enumerate() {
        if a == "--" {
            break;
        }
        let t = a.trim_start_matches('-');
        if !a.starts_with('-') {
            continue;
        }
        let n = t.split('=').next().unwrap_or("");
        if names.contains(&n) {
            best = Some((i, n.to_string()));
        }
    }
    match best {
        Some((_, n)) => fs.get_str(&n),
        None => String::new(),
    }
}

/// net.InterfaceByName + Addrs check
fn validate_interface(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    let mut found = false;
    let mut has_addr = false;
    unsafe {
        let mut ifa: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifa) == 0 {
            let mut p = ifa;
            while !p.is_null() {
                let n = std::ffi::CStr::from_ptr((*p).ifa_name).to_string_lossy();
                if n == name {
                    found = true;
                    let a = (*p).ifa_addr;
                    if !a.is_null() {
                        let fam = (*a).sa_family as i32;
                        if fam == libc::AF_INET || fam == libc::AF_INET6 {
                            has_addr = true;
                        }
                    }
                }
                p = (*p).ifa_next;
            }
            libc::freeifaddrs(ifa);
        }
    }
    if !found {
        return Err(format!("cannot find network interface {}: route ip+net: no such network interface", crate::flags::go_quote(name)));
    }
    if !has_addr {
        return Err(format!("network interface {} has no address", crate::flags::go_quote(name)));
    }
    Ok(())
}

fn add_common(fs: &mut FlagSet) {
    fs.bool("verbose", false, "whether to print out systems log");
    fs.string("interface", "", "specify outbound network interface name");
    fs.string("i", "", "alias of -interface");
}

/// parseFlag
fn parse_flag(fs: &mut FlagSet) -> String {
    add_common(fs);
    let argv: Vec<String> = args().into_iter().skip(2).collect();
    fs.parse(&argv);
    if fs.get_bool("verbose") {
        log::set_level(Level::Log);
    }
    let iface = last_of(&argv[..argv.len() - fs.args.len()], fs, &["interface", "i"]);
    if let Err(e) = validate_interface(&iface) {
        crate::derror!("MiaoSpeed CLI | {}", e);
        std::process::exit(1);
    } else if !iface.is_empty() {
        proxy_core::dialer::set_default_interface(&iface);
        crate::dwarn!("MiaoSpeed CLI | Outbound interface set to: {}", iface);
    } else {
        proxy_core::dialer::set_default_interface("");
    }
    iface
}

pub fn run() {
    log::init_offset();
    let a = args();
    let sub = a.get(1).cloned().unwrap_or_default();
    match sub.as_str() {
        "misc" => run_misc(),
        "server" => run_server(),
        "script" => run_script(),
        _ => run_default(),
    }
}

fn run_default() {
    let name = cmd_name();
    let mut fs = FlagSet::new(&name);
    fs.bool("version", false, "display version and exit");
    let argv: Vec<String> = args().into_iter().skip(1).collect();
    fs.parse(&argv);
    let mut o = std::io::stdout();
    if fs.get_bool("version") {
        let _ = writeln!(o, "{}", LOGO);
        let _ = writeln!(o, "version: {}", build::VERSION);
        let _ = writeln!(o, "commit: {}", build::COMMIT);
        let _ = writeln!(o, "compilation time: {}", build::COMPILATIONTIME);
        let _ = o.flush();
        std::process::exit(0);
    }
    fs.print_usage();
    let mut s = String::new();
    s.push('\n');
    s.push_str(&format!("Subcommands of {name}:\n"));
    s.push_str("  server\n");
    s.push_str("        start the miaospeed backend as a server.\n");
    s.push_str("        use -connect to dial OUT to a client when this host has no public ip:\n");
    s.push_str(&format!("        {name} server -connect wss://panel.example.com/reverse -token YOUR_TOKEN\n"));
    s.push_str("        -connect can be repeated (or comma separated) to serve several endpoints:\n");
    s.push_str(&format!("        {name} server -connect wss://a.example.com/reverse -connect wss://b.example.com/reverse -token YOUR_TOKEN\n"));
    s.push_str("  script\n");
    s.push_str("        run a temporary script test to test the correctness of your script.\n");
    s.push_str("  misc\n");
    s.push_str("        other utility toolkit provided by miaospeed.\n");
    s.push_str("Run this command to see the usage of the server option: \n");
    s.push_str(&format!("  {name} server -help\n"));
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
    std::process::exit(0);
}

fn read_file(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    match std::fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            crate::dwarn!("cannot read the file: {}, err: open {}: {}", path, path, crate::util::errno_text(&e));
            String::new()
        }
    }
}

fn init_config_server() -> GlobalConfig {
    let name = cmd_name();
    let mut fs = FlagSet::new(&format!("{name} server"));
    fs.string("token", "", "specify the token used to sign request");
    fs.string("bind", "", "bind a socket, can be format like 0.0.0.0:8080 or /tmp/unix_socket");
    fs.string("pprof", "", "enable pprof server, bind address format like 127.0.0.1:6060");
    fs.uint("connthread", 64, "parallel threads when processing normal connectivity tasks");
    fs.uint("tasklimit", 1000, "limit of tasks in queue, default with 1000");
    fs.uint64("speedlimit", 0, "speed ratelimit (in Bytes per Second), default with no limits");
    fs.uint("pausesecond", 0, "pause such period after each speed job (seconds)");
    fs.bool("mtls", false, "enable embedded certs for TLS verification.");
    fs.bool("nospeed", false, "decline all download speedtest requests");
    fs.bool("upload", false, "enable all upload speedtest requests");
    fs.bool("ipv6", false, "enable ipv6 support");
    fs.string("mmdb", "", "reroute all geoip query to local mmdbs. for example: test.mmdb,testcity.mmdb");
    fs.string("path", "", "specific websocket path you want, default '/'");
    fs.string("allowip", "0.0.0.0/0,::/0", "allow ip range, can be format like 192.168.1.0/24,10.12.13.2");
    fs.string("whitelist", "", "bot id whitelist, can be format like 1111,2222,3333");
    fs.string("serverpublickey", "", "server certificate (PEM format), replaces the embedded ones");
    fs.string("serverprivatekey", "", "private key (PEM format) for -serverpublickey");
    fs.string("clientca", "", "path to client CA certificate (PEM) - enables optional mTLS: verify client cert if presented, allow without");
    fs.bool("demo", false, "run server in demo mode with default configs");
    fs.list(
        "connect",
        "reverse connection: dial OUT to a websocket endpoint hosted by the client, e.g. wss://panel.example.com/reverse. Repeat the flag (or separate the urls with a comma) to serve several endpoints. Useful when this host has no public ip",
    );
    fs.list_splitter = config::split_connect_values;
    let iface = parse_flag(&mut fs);

    let mut g = GlobalConfig {
        token: fs.get_str("token"),
        binder: fs.get_str("bind"),
        pprof_binder: fs.get_str("pprof"),
        network_interface: iface,
        speed_limit: fs.get_uint("speedlimit"),
        task_limit: fs.get_uint("tasklimit"),
        pause_second: fs.get_uint("pausesecond"),
        conn_task_threading: fs.get_uint("connthread"),
        miaoko_signed_tls: fs.get_bool("mtls"),
        no_speed_flag: fs.get_bool("nospeed"),
        enable_upload_speed_flag: fs.get_bool("upload"),
        enable_ipv6: fs.get_bool("ipv6"),
        maxmind_db: fs.get_str("mmdb"),
        ..Default::default()
    };
    let connect: Vec<String> = fs.get_list("connect").iter().flat_map(|v| config::split_connect_values(v)).collect();
    let (valid, rejected, dup) = config::parse_connect_endpoints(&connect);
    for p in &rejected {
        crate::derror!("MiaoSpeed Server | Invalid -connect endpoint, {}", p);
    }
    if !rejected.is_empty() {
        std::process::exit(1);
    }
    for d in &dup {
        crate::dwarn!("MiaoSpeed Server | Duplicated -connect endpoint dropped, url={}", d);
    }
    g.connect_urls = valid.clone();
    if !valid.is_empty() {
        g.connect_url = valid[0].clone();
        if g.token.is_empty() {
            crate::derror!("MiaoSpeed Server | -connect requires -token to authenticate with the client");
            std::process::exit(1);
        }
        if g.binder.is_empty() {
            crate::dwarn!("MiaoSpeed Server | -connect is set without -bind, running in reverse-only mode (no inbound listener)");
        }
        if valid.len() > 1 {
            crate::dwarn!("MiaoSpeed Server | Serving {} reverse endpoints", valid.len());
        }
    }
    let wl = fs.get_str("whitelist");
    g.white_list = Some(if wl.is_empty() { Vec::new() } else { wl.split(',').map(|s| s.to_string()).collect() });
    let allow = fs.get_str("allowip");
    if !allow.is_empty() {
        if allow == "0.0.0.0/0,::/0" {
            crate::dwarn!("MiaoSpeed Server | Allow ip range is set to 0.0.0.0/0,::/0, which means any ip can access this server.");
        }
        g.allow_ips = Some(allow.split(',').map(|s| s.to_string()).collect());
    }
    let path = fs.get_str("path");
    g.path = if path.is_empty() { "/".into() } else { format!("/{}", path.strip_prefix('/').unwrap_or(&path)) };

    if fs.get_bool("demo") {
        if g.binder.is_empty() {
            g.binder = "127.0.0.1:8765".into();
        }
        if g.token.is_empty() {
            g.token = uuid::Uuid::new_v4().to_string();
        }
        g.miaoko_signed_tls = true;
        g.enable_ipv6 = true;
        if path.is_empty() {
            g.path = format!("/{}", uuid::Uuid::new_v4());
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(g.to_json());
        let mut o = std::io::stdout();
        let _ = writeln!(o, "===============================\tCopy it to your client\t================================");
        let _ = writeln!(o, "miaospeed://{b64}");
        let _ = writeln!(o, "===============================\tEnd of line\t================================");
    }
    if g.connect_endpoints().is_empty() && g.binder.is_empty() {
        crate::derror!("MiaoSpeed Server | both -bind and -connect are empty, nothing to serve");
        std::process::exit(1);
    }
    if g.path == "/" {
        crate::dwarn!("MiaoSpeed Server | Using an unsafe websocket path: {}", g.path);
    } else {
        crate::dwarn!("MiaoSpeed Server | Using a custom websocket path: {}", g.path);
    }
    let (pk, sk) = (fs.get_str("serverpublickey"), fs.get_str("serverprivatekey"));
    if !pk.is_empty() || !sk.is_empty() {
        if pk.is_empty() || sk.is_empty() {
            crate::derror!("MiaoSpeed Server | -serverpublickey and -serverprivatekey must be given together");
            std::process::exit(1);
        }
        let (pub_, pri) = (read_file(&pk), read_file(&sk));
        if pub_.is_empty() || pri.is_empty() {
            crate::derror!("MiaoSpeed Server | cannot read the certificate pair {} / {}", pk, sk);
            std::process::exit(1);
        }
        if let Err(e) = crate::server::set_server_certificate(&pub_, &pri) {
            crate::derror!("MiaoSpeed Server | cannot load the TLS certificate {}, error={}", pk, e);
            std::process::exit(1);
        }
        crate::dwarn!("MiaoSpeed Server | overriding the embedded TLS certificates | {}", pk);
    }
    let ca = fs.get_str("clientca");
    if !ca.is_empty() {
        if !g.miaoko_signed_tls {
            crate::dwarn!("MiaoSpeed Server | clientca is configured but -mtls is disabled; client certificate verification will not be used");
        }
        let data = read_file(&ca);
        if data.is_empty() {
            crate::derror!("Failed to read client CA certificate from {}", ca);
            std::process::exit(1);
        }
        if !crate::server::load_client_ca(&data) {
            crate::derror!("Failed to parse client CA certificate from {}, no valid PEM data", ca);
            std::process::exit(1);
        }
        crate::dlog!("Loaded client CA for optional mTLS verification");
    }
    g
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().max_blocking_threads(256).build().expect("tokio runtime")
}

fn run_server() {
    let mut o = std::io::stdout();
    let _ = writeln!(o, "{}", LOGO);
    let _ = o.flush();
    let g = init_config_server();
    proxy_core::dialer::set_ipv6_enabled(g.enable_ipv6);
    set_gcfg(g);
    crate::dwarn!("MiaoSpeed version: {}, vendor(mihomo) version: {}", build::VERSION, build::MIHOMO_VERSION);
    if crate::mmdb::load(&gcfg().maxmind_db).is_err() {
        std::process::exit(1);
    }
    let rt = runtime();
    rt.block_on(async {
        crate::session::start_task_server();
        start_pprof();
        let eps = gcfg().connect_endpoints();
        if !eps.is_empty() {
            crate::reverse::run_reverse_connector(&eps);
        }
        if !gcfg().binder.is_empty() {
            crate::server::clean_up_server();
            tokio::spawn(crate::server::init_server());
        }
        wait_signal().await;
        crate::dlog!("task server shutted down.");
        crate::dlog!("task server shutted down.");
        crate::server::clean_up_server();
        crate::dlog!("Shutting down.");
    });
    std::process::exit(0);
}

async fn wait_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut a = signal(SignalKind::interrupt()).expect("signal");
    let mut b = signal(SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = a.recv() => {}
        _ = b.recv() => {}
    }
}

fn start_pprof() {
    let bind = gcfg().pprof_binder.trim().to_string();
    if bind.is_empty() {
        return;
    }
    tokio::spawn(async move {
        crate::dwarn!("MiaoSpeed PProf | Start Listening, bind={}", bind);
        let l = match crate::util::listen_tcp(&bind).await {
            Ok(l) => l,
            Err(e) => {
                crate::derror!("MiaoSpeed PProf | Cannot serve on socket {}, error={}", bind, e);
                return;
            }
        };
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (code, body) = if path.starts_with("/debug/pprof") {
                    ("200 OK", "<html><head><title>/debug/pprof/</title></head><body>/debug/pprof/<br><p>Set debug=1 as a query parameter to export in legacy text format</p></body></html>\n".to_string())
                } else {
                    ("404 Not Found", "404 page not found\n".to_string())
                };
                let ctype = if code.starts_with("200") { "text/html; charset=utf-8" } else { "text/plain; charset=utf-8" };
                let resp = format!("HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
}

fn run_script() {
    let name = cmd_name();
    let mut fs = FlagSet::new(&format!("{name} script"));
    fs.string("file", "", "specify a script file to perform a test.");
    parse_flag(&mut fs);
    let file = fs.get_str("file");
    if file.is_empty() {
        crate::derror!("Script Test | File name cannot be empty.");
        std::process::exit(1);
    }
    let content = match std::fs::read(&file) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => {
            crate::derror!("Script Test | Cannot read the file, path={}", file);
            std::process::exit(1);
        }
    };
    log::set_level(Level::Info);
    crate::dwarn!("MiaoSpeed speedtesting client {}", build::VERSION);
    set_gcfg(GlobalConfig::default());
    let rt = runtime();
    let res = rt.block_on(async move {
        let v: crate::vendors::ArcVendor = std::sync::Arc::new(crate::vendors::local::Local::new(""));
        crate::dinfo!("Script Test | Using vendor {}", v.vtype());
        let sc = crate::protocol::Script { content, ..Default::default() };
        crate::macros::script::js(move || crate::macros::script::exec_script(Some(v), &sc)).await
    });
    let mut w = crate::json::Writer::new(crate::json::Dialect::Iter);
    w.begin_object().key("Text").string(&res.text).key("Color").string(&res.color).key("Background").string(&res.background).key("TimeElapsed").int(res.time_elapsed).end_object();
    let mut o = std::io::stdout();
    let _ = writeln!(o, "\n{}", w.out);
    let _ = o.flush();
    std::process::exit(0);
}

const MAXMIND_URL: &str = "https://download.maxmind.com/app/geoip_download?edition_id={e}&license_key={k}&suffix=tar.gz";

fn find_and_extract(gz: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use std::io::Read;
    let dec = flate2::read::GzDecoder::new(gz);
    let mut ar = tar::Archive::new(dec);
    let mut out = Vec::new();
    let entries = ar.entries().map_err(|e| e.to_string())?;
    for e in entries {
        let mut e = e.map_err(|e| e.to_string())?;
        if e.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let name = e.path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        if name.ends_with(".mmdb") {
            let mut b = Vec::new();
            if e.read_to_end(&mut b).is_ok() {
                out.push((name, b));
            }
        }
    }
    Ok(out)
}

fn run_misc() {
    let name = cmd_name();
    let mut fs = FlagSet::new(&format!("{name} misc"));
    fs.string("maxmind-update-license", "", "specify a maxmind license to update database.");
    parse_flag(&mut fs);
    let key = fs.get_str("maxmind-update-license");
    if key.is_empty() {
        let mut o = std::io::stdout();
        let _ = write!(o, "You have not specify any options, please call {name} misc -help to see all available commands.\n");
        let _ = o.flush();
        return;
    }
    set_gcfg(GlobalConfig::default());
    let rt = runtime();
    rt.block_on(async move {
        for edition in ["GeoLite2-ASN", "GeoLite2-City"] {
            let url = MAXMIND_URL.replace("{e}", edition).replace("{k}", &key);
            let opts = crate::http::ReqOpts {
                url: url.clone(),
                headers: vec![("User-Agent".into(), format!("curl/7.73.0 miaospeed/{}", build::VERSION))],
                ..Default::default()
            };
            let r = tokio::time::timeout(std::time::Duration::from_secs(600), crate::http::request_bytes(None, &opts)).await;
            let bytes = match r {
                Ok(Ok((_, b))) => b,
                Ok(Err(e)) => {
                    crate::derror!("Maxmind Updater | Cannot fetch content from server, edition={} err=Get {:?}: {}", edition, url, e);
                    continue;
                }
                Err(_) => {
                    crate::derror!("Maxmind Updater | Cannot fetch content from server, edition={} err=Get {:?}: context deadline exceeded", edition, url);
                    continue;
                }
            };
            match find_and_extract(&bytes) {
                Ok(files) if !files.is_empty() => {
                    for (file, b) in files {
                        match std::fs::write(&file, &b) {
                            Ok(()) => crate::dwarn!("Maxmind Updater | File updated, edition={} size={} file={}", edition, b.len(), file),
                            Err(e) => crate::derror!("Maxmind Updater | Create local file, edition={} size={} file={} err=open {}: {}", edition, b.len(), file, file, crate::util::errno_text(&e)),
                        }
                    }
                }
                _ => crate::derror!("Maxmind Updater | Cannot extract content from gzip file, edition={} size={}", edition, bytes.len()),
            }
        }
    });
}
