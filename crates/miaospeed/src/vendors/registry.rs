//! mihomo `type:` -> native outbound constructor.

use proxy_core::outbound::ParseFn;

/// Every protocol crate contributes its `TYPES` list here.
pub fn registry() -> Vec<(&'static str, ParseFn)> {
    let mut v: Vec<(&'static str, ParseFn)> = Vec::new();
    v.extend_from_slice(proxy_basic::TYPES);
    v.extend_from_slice(proxy_ss::TYPES);
    v.extend_from_slice(proxy_ssr::TYPES);
    v.extend_from_slice(proxy_v2ray::TYPES);
    v.extend_from_slice(proxy_quic::TYPES);
    v.extend_from_slice(proxy_quicx::TYPES);
    v.extend_from_slice(proxy_tunnel::TYPES);
    v.extend_from_slice(proxy_newproto::TYPES);
    v
}

pub fn find(t: &str) -> Option<ParseFn> {
    static REG: std::sync::OnceLock<Vec<(&'static str, ParseFn)>> = std::sync::OnceLock::new();
    REG.get_or_init(registry).iter().find(|(n, _)| *n == t).map(|(_, f)| *f)
}

/// interfaces.AllProxyTypes
pub const ALL_PROXY_TYPES: &[&str] = &[
    "Shadowsocks", "ShadowsocksR", "Snell", "Socks5", "Http", "Vmess", "Trojan", "Vless", "Hysteria",
    "Hysteria2", "TUIC", "Wireguard", "SSH", "Mieru", "AnyTLS", "Sudoku", "Masque", "TrustTunnel",
    "GostRelay", "ShadowQuic", "X365", "Miu", "OpenVPN",
];

pub fn valid_kind(k: &str) -> bool {
    ALL_PROXY_TYPES.iter().any(|t| t.eq_ignore_ascii_case(k))
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_upstream_type_registered_once() {
        let want = [
            "ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2", "wireguard",
            "tuic", "shadowquic", "gost-relay", "x365", "ssh", "mieru", "anytls", "miu", "sudoku", "masque",
            "trusttunnel", "openvpn",
        ];
        let reg = super::registry();
        for w in want {
            assert_eq!(reg.iter().filter(|(n, _)| *n == w).count(), 1, "type {w}");
        }
        assert_eq!(reg.len(), want.len());
    }
}
