//! service/macros/hijack

use std::sync::OnceLock;

use crate::http::{self, ReqOpts};
use crate::vendors::ArcVendor;

const CHECK_URL_GOOGLE: &str = "https://ipv4.google.com/sorry/index";
const CHECK_SNI_GOOGLE_DL: &str = "dl.google.com";
const CHECK_SNI_GOOGLE: &str = "ipv4.google.com";
const TIMEOUT: i64 = 7000;

pub fn extract_ip_address(body: &[u8]) -> String {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"IP address:\s*([0-9a-fA-F\.:]+)<br>").unwrap());
    let s = String::from_utf8_lossy(body);
    re.captures(&s).and_then(|c| c.get(1)).map(|m| m.as_str().to_string()).unwrap_or_default()
}

pub async fn check(p: &ArcVendor) -> (String, String) {
    let a = ReqOpts { url: CHECK_URL_GOOGLE.into(), sni: CHECK_SNI_GOOGLE_DL.into(), ..Default::default() };
    let (speed, _, _) = http::request_with_retry(Some(p), 3, TIMEOUT, &a).await;
    let b = ReqOpts { url: CHECK_URL_GOOGLE.into(), sni: CHECK_SNI_GOOGLE.into(), ..Default::default() };
    let (real, _, _) = http::request_with_retry(Some(p), 3, TIMEOUT, &b).await;
    (extract_ip_address(&speed.unwrap_or_default()), extract_ip_address(&real.unwrap_or_default()))
}
