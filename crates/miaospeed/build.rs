// Build-time constants, mirroring upstream's -ldflags and go:embed inputs:
//   MIAOSPEED_VERSION, MIAOSPEED_COMMIT, MIAOSPEED_COMPILATIONTIME, MIAOSPEED_BRAND,
//   MIAOSPEED_MIHOMO_VERSION, MIAOSPEED_BUILD_TOKEN (contents of BUILDTOKEN.key)
//   or MIAOSPEED_BUILD_TOKEN_FILE, MIAOSPEED_TLS_DIR (directory of <name>.crt/.key).
use std::env;
use std::fmt::Write;
use std::fs;
use std::path::Path;

fn main() {
    for k in [
        "MIAOSPEED_VERSION",
        "MIAOSPEED_COMMIT",
        "MIAOSPEED_COMPILATIONTIME",
        "MIAOSPEED_BRAND",
        "MIAOSPEED_MIHOMO_VERSION",
        "MIAOSPEED_BUILD_TOKEN",
        "MIAOSPEED_BUILD_TOKEN_FILE",
        "MIAOSPEED_TLS_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={k}");
    }
    let get = |k: &str| env::var(k).unwrap_or_default();
    let mut token = get("MIAOSPEED_BUILD_TOKEN");
    let tf = get("MIAOSPEED_BUILD_TOKEN_FILE");
    if !tf.is_empty() {
        println!("cargo:rerun-if-changed={tf}");
        token = fs::read_to_string(&tf).expect("read MIAOSPEED_BUILD_TOKEN_FILE");
    }
    let mut out = String::new();
    let version = { let v = get("MIAOSPEED_VERSION"); if v.is_empty() { "4.6.X".to_string() } else { v } };
    let mihomo = { let v = get("MIAOSPEED_MIHOMO_VERSION"); if v.is_empty() { "v1.19.23".to_string() } else { v } };
    writeln!(out, "pub const VERSION: &str = {:?};", version).unwrap();
    writeln!(out, "pub const COMMIT: &str = {:?};", get("MIAOSPEED_COMMIT")).unwrap();
    writeln!(out, "pub const COMPILATIONTIME: &str = {:?};", get("MIAOSPEED_COMPILATIONTIME")).unwrap();
    writeln!(out, "pub const BRAND: &str = {:?};", get("MIAOSPEED_BRAND")).unwrap();
    writeln!(out, "pub const MIHOMO_VERSION: &str = {:?};", mihomo).unwrap();
    writeln!(out, "pub const BUILDTOKEN: &str = {:?};", token).unwrap();
    // TLS pairs
    let dir = get("MIAOSPEED_TLS_DIR");
    let mut pairs: Vec<(String, String, String)> = Vec::new();
    if !dir.is_empty() {
        println!("cargo:rerun-if-changed={dir}");
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(stem) = name.strip_suffix(".crt") {
                    let crt = Path::new(&dir).join(&name);
                    let key = Path::new(&dir).join(format!("{stem}.key"));
                    let c = fs::read_to_string(&crt).unwrap_or_default();
                    let k = fs::read_to_string(&key).unwrap_or_default();
                    pairs.push((stem.to_string(), c, k));
                }
            }
        }
    }
    let rank = |n: &str| match n { "miaospeed_tls" => 0, "miaoko" => 1, _ => 2 };
    pairs.sort_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then(a.0.cmp(&b.0)));
    writeln!(out, "pub const TLS_PAIRS: &[(&str, &str, &str)] = &[").unwrap();
    for (n, c, k) in &pairs {
        writeln!(out, "    ({:?}, {:?}, {:?}),", n, c, k).unwrap();
    }
    writeln!(out, "];").unwrap();
    let dst = Path::new(&env::var("OUT_DIR").unwrap()).join("build_consts.rs");
    fs::write(dst, out).unwrap();
}
