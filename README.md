# miaospeed（Rust 重写）

这是 [AirportR/miaospeed](https://github.com/AirportR/miaospeed)（对齐版本 `73799a5`，内核为 AirportR/mihomo `v1.19.33-x365-miu.2`）的 Rust 完整重写。目标是：

- 功能对齐：命令行、WebSocket 协议、签名、反向连接（msr-v1）、全部测试矩阵、JS 脚本引擎、全部 23 种代理协议。
- 直接替换：已经部署了原版的机器，换上这里的二进制即可，参数、配置和客户端（koipy 等）都不用改。
- 不依赖外部程序：所有代理协议都在进程内原生实现，不调用 mihomo 或其他外部二进制。
- 主流协议性能优于原版。

## 直接替换原版

二进制的命令行与原版一致（`server` / `script` / `misc` 子命令，`-bind`、`-token`、`-connect`、`-mtls`、`-whitelist` 等参数含义和默认值相同，`-help` 输出逐字节一致）。

要让客户端认可，Rust 二进制必须和原版**使用同一个 BUILDTOKEN 和同一套内嵌 TLS 证书**构建，这两样在原版里也是编译时写进二进制的：

| 原版 | 本仓库 |
| --- | --- |
| `utils/embeded/BUILDTOKEN.key` | 环境变量 `MIAOSPEED_BUILD_TOKEN`（内容）或 `MIAOSPEED_BUILD_TOKEN_FILE`（文件路径） |
| `preconfigs/embeded/tls/*.crt/*.key` | 环境变量 `MIAOSPEED_TLS_DIR`（放 `<名字>.crt` 和 `<名字>.key` 的目录） |
| `-ldflags -X main.VERSION/COMMIT/COMPILATIONTIME/MihomoVersion` | `MIAOSPEED_VERSION`、`MIAOSPEED_COMMIT`、`MIAOSPEED_COMPILATIONTIME`、`MIAOSPEED_MIHOMO_VERSION` |

GitHub Actions 的发布流程（`.github/workflows/build-releases.yml`）沿用原版的 secret 名字：`MS_BUILDTOKEN`、`MIAOSPEED_CRT`/`MIAOSPEED_KEY`、`KOIPY_TLS_CRT`/`KOIPY_TLS_KEY`。在本仓库配好这几个 secret 后打 tag，就会产出 `miaospeed-linux-amd64-<版本>.tar.gz` 和 `miaospeed-linux-arm64-<版本>.tar.gz`。

## 构建

```sh
# 本机构建
MIAOSPEED_BUILD_TOKEN_FILE=/path/BUILDTOKEN.key MIAOSPEED_TLS_DIR=/path/tls \
cargo build --release -p miaospeed

# 静态二进制（musl），amd64 与 arm64
pip install ziglang cargo-zigbuild
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl -p miaospeed
cargo zigbuild --release --target aarch64-unknown-linux-musl -p miaospeed
```

静态二进制使用 mimalloc 作为内存分配器，musl 自带的分配器在多线程下会让 gRPC、AnyTLS 等路径的吞吐掉一半以上。

## 实现范围

**后端**：WebSocket 服务端（TCP 与 Unix socket、自定义路径、TLS/mTLS、`-clientca` 可选客户端证书）、请求签名校验、白名单、IP 允许列表、任务队列与并发、限速、`-nospeed`/`-upload`/`-pausesecond`、反向连接（`-connect`，多端点、连接池自动伸缩）、`-interface`、`-ipv6`、`-mmdb`、`script` 与 `misc` 子命令。

**测试矩阵**：`TEST_PING_*`（RTT、连接耗时、最大值、标准差、丢包）、`TEST_HTTP_CODE`、`SPEED_*`、`USPEED_*`、`UDP_TYPE`（RFC 5780 NAT 类型）、`GEOIP_INBOUND`/`GEOIP_OUTBOUND`、`TEST_HIJACK_DETECTION`、`TEST_SCRIPT`、`DEBUG_SLEEP`。脚本引擎用 QuickJS（rquickjs），内置 `predefined.js`、默认 IP / GeoIP 脚本。

**代理协议（23 种，均为原生实现）**：

| 类别 | 协议 |
| --- | --- |
| 基础 | `http`、`socks5`、`ssh` |
| Shadowsocks 系 | `ss`（全部加密方式含 2022/EIH、UoT、obfs、v2ray-plugin、gost-plugin、kcptun、shadow-tls v1–v3、restls、jls）、`ssr`、`snell` v1–v5 |
| V2Ray 系 | `vmess`、`vless`（含 encryption、XTLS Vision、REALITY）、`trojan`、`x365`；传输层 ws、http、h2、grpc、xhttp、mkcp、mekya |
| QUIC 系 | `hysteria2`（含 salamander、Brutal、端口跳跃）、`hysteria`、`tuic` v4/v5、`trusttunnel`、`shadowquic`、`masque` |
| 隧道 | `wireguard`（含 AmneziaWG）、`openvpn` |
| 新协议 | `anytls`、`mieru`、`sudoku`、`miu`、`gost-relay` |

uTLS 指纹（`client-fingerprint`）、REALITY、Vision、ShadowTLS、Restls、JLS 使用仓库内自带的 TLS 1.3 实现（`crates/proxy-xtls`）。

ECH（`ech-opts`）在 vless、vmess、trojan（含 ws/grpc/xhttp）、AnyTLS、hysteria、hysteria2、tuic、trusttunnel 和 ss 的 v2ray-plugin/gost-plugin 上生效，Vision 的外层 TLS 也支持（含 uTLS 指纹和 HelloRetryRequest）。配置来源与原版相同：`config` 直接给出 ECHConfigList；不给时按 TLS 服务器名（或 `query-server-name`）向系统 DNS（`/etc/resolv.conf`，没有则用 114.114.114.114 和 8.8.8.8）查询 HTTPS 记录。服务端拒绝 ECH 时连接失败，报错 `tls: server rejected ECH`，不会退回明文 SNI。HPKE 支持 DHKEM(X25519, HKDF-SHA256) 搭配 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305，与 Go crypto/tls 相同。

## 测试与对比

- 单元测试：`cargo test --workspace --release`。
- 互通测试：各协议 crate 下的 `tests/`，对接真实 mihomo 服务端，标记为 `#[ignore]`，用 `cargo test -- --include-ignored` 运行。
- 与原版的端到端对比：`tests/e2e/`，同一台机器上同时运行 Go 原版和 Rust 版，发送相同请求后逐字段比对结果（只忽略任务 UUID、计时和测出的速率这类本身随机的值）。

| 对比项 | 结果 |
| --- | --- |
| `harness.py`：协议、HTTP、全部矩阵、脚本、TLS、UDP、测速等 29 个场景 | 29/29 一致 |
| `reverse.py`：反向连接握手、控制链路、连接池伸缩 | 全部一致 |
| `protocols.py`：12 个主流协议的连通性、HTTP 状态码、丢包、NAT 类型 | 12/12 一致 |
| 命令行输出（`-help`、`-version`、各子命令错误提示） | 13 个用例逐字节一致 |

### 性能（同机，4 线程下载 5 秒，取 2 轮最好值）

静态 musl 二进制 vs 原版 Go 二进制，服务端为 mihomo：

| 协议 | Go MB/s | Rust MB/s | Go CPU 秒/GB | Rust CPU 秒/GB |
| --- | ---: | ---: | ---: | ---: |
| ss aes-128-gcm | 3012 | 3458 | 0.452 | 0.295 |
| ss 2022-blake3-aes-128-gcm | 3499 | 3763 | 0.355 | 0.274 |
| ss chacha20-ietf-poly1305 | 2030 | 2186 | 0.769 | 0.651 |
| vmess tcp | 2907 | 3242 | 0.448 | 0.301 |
| vmess ws+tls | 2242 | 2413 | 0.654 | 0.519 |
| vless tls | 3186 | 3306 | 0.429 | 0.373 |
| trojan tls | 3281 | 3455 | 0.394 | 0.333 |
| trojan grpc | 662 | 1106 | 1.804 | 0.845 |
| hysteria2 | 539 | 755 | 2.607 | 1.173 |
| tuic v5 | 528 | 747 | 2.637 | 1.191 |
| anytls | 2811 | 2936 | 0.545 | 0.468 |
| snell v3 | 3071 | 3414 | 0.436 | 0.309 |

资源占用（`bench.py`，3 轮中位数）：

| 指标 | Go | Rust |
| --- | ---: | ---: |
| 空闲常驻内存 | 30.8 MB | 9.9 MB |
| 200 节点 × 3 次延迟测试，CPU 时间 | 0.10 s | 0.03 s |
| 200 节点延迟测试墙钟时间 | 0.084 s | 0.080 s |
| socks5 4 线程测速 | 5077 MB/s | 5572 MB/s |
| 测速 CPU 秒/GB | 0.283 | 0.216 |
| 峰值常驻内存 | 49.8 MB | 25.0 MB |

## 已知差异

- 未实现：vless/vmess 的 `tlsmirror` 传输、xhttp 的 HTTP/3 模式、hysteria v1 的 faketcp。
- `congestion-controller: bbr` 的 `bbr-profile`（conservative / standard / aggressive）调整启动增益、拥塞窗口增益、启动轮数等参数；quic-go 里依赖发送节奏控制的超调检测（overshoot detection）在 quinn 上无法实现，未包含。
- 节点里的 `smux` 与原版一样不生效：原版用 yaml.v2 解析节点，嵌套表的类型断言失败，smux 被跳过，这里保持同样的行为。
- 普通 TLS（rustls）不模仿浏览器指纹：`client-fingerprint` 只在 REALITY、ShadowTLS 等走自带 TLS 实现的路径上生效。
- `-pprof` 只接受参数，不启动 pprof 服务（Go 专有）。
- TLS 服务端的 ALPN 只提供 `http/1.1`。
- 原版会因 panic 崩溃的少数畸形输入，这里返回错误而不崩溃；个别错误提示文字与原版不同。
- WebSocket 文本帧中的非法 UTF-8：原版（gorilla）照常接收，这里按 RFC 拒绝。

## 许可

AGPL-3.0，与原版相同。
