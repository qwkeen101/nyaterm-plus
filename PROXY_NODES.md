# 节点代理（VLESS / Hysteria2 / Trojan）

NyaTerm Plus 自有功能，上游 nyakang/nyaterm 没有。最初在 `3444ec2dc feat(network): add VLESS/Hysteria2/Trojan proxies, subscriptions, and latency testing` 中加入。

## 定位

把 VLESS、Hysteria2、Trojan 节点保存为 NyaTerm 的**代理**，让 **SSH、Telnet、Raw TCP 连接**经节点到达服务器。
它不是全局 VPN：只有在连接里选了该代理的会话才走节点，系统网络不受影响。

## 支持的协议与参数

| 协议 | 参数 |
|---|---|
| VLESS | UUID、Flow、Reality（公钥 / Short ID）、TLS、uTLS 指纹、SNI；传输 TCP / WS / gRPC / HTTPUpgrade / HTTP/2 及 Path、Host、Service Name |
| Hysteria2 | 密码、Salamander 混淆及混淆密码、端口跳跃、证书指纹（pin SHA-256）、上下行带宽 |
| Trojan | 密码、TLS / SNI、传输方式 |

三种协议都可选「跳过 TLS 证书校验」。

## 添加节点

1. **手动**：在「代理」页新建代理，协议选 vless / hysteria2 / trojan。
2. **粘贴链接**：贴入 `vless://`、`hy2://` 或 `trojan://` 链接，点「解析」自动填充。
3. **订阅**：见下一节。

## 订阅

- 格式：Base64、明文链接列表、Clash YAML、sing-box JSON。拉取时直连，不经过任何代理；超时 20 秒，响应上限 8 MiB。
- **只保存勾选的节点**：获取后可搜索、全选当前、清空当前；不支持的协议会被跳过并计数提示。
- **更新只刷新已保存的节点**：未勾选的节点永远不会被拉入代理列表；订阅里已下线的节点会保留并提示。
- **删除订阅不删节点**：已保存的节点转为独立代理继续可用。
- 可设置默认保存分类。
- **自动更新**：每个订阅可以设自动更新间隔（1–720 小时，留空表示关闭）。到时间后在后台刷新已保存的节点，规则和手动点「更新」一样，新节点仍要手动勾选。
  - 后台更新不改状态栏，也不弹窗。失败时只在订阅卡片上显示「上次更新失败：原因」，下次成功后自动消失；失败后最多 30 分钟重试一次（间隔更短时按间隔）。
  - 节点没有变化时只记录更新时间，不改写代理列表，不会因为例行检查触发云同步。
  - 多个窗口时由控制器统一排期，同一订阅只会被一个窗口更新；每分钟检查一次是否到期。

## 延迟测试

- 单个测速、全部测速、按延迟排序；代理列表和订阅选节点界面都有。
- 测的是**真实端到端延迟**：经节点请求 `cp.cloudflare.com:80` 并等待 HTTP 204。
- 所有节点共用一个临时 sing-box 进程（按认证用户名区分路由），因此进程启动时间不计入延迟；若某个节点导致整批启动失败，会自动退回逐个测试（最多 4 个并行）。最多 10 个节点同时测试。
- 结果显示毫秒数、「超时」或「不可达」。SOCKS5 / HTTP 代理直接测试，不经过 sing-box。

## 使用

在连接编辑器的代理下拉框里选择节点。列表中 Hysteria2 显示为「HY2」。

## 运行原理

- 每个使用节点的连接启动一个独立的 `sing-box` 子进程，只监听 `127.0.0.1` 的随机端口，并使用每个会话随机生成的 SOCKS5 用户名和密码。
- 启动超时 6 秒。连接关闭后子进程结束，临时配置文件删除。
- sing-box 的查找顺序：
  1. 环境变量 `NYATERM_SINGBOX_BIN`；
  2. 程序目录下的 `sing-box(.exe)`、`bin/`、`sing-box/`；
  3. 开发时的 `target/singbox-package/<target>/`；
  4. 系统 `PATH`。

## 数据与安全

- 订阅链接、Hysteria2 混淆密码使用主密钥加密保存（`PROXY_SECRET_PREFIX` 前缀）。
- Reality 公钥 / Short ID、混淆密码、订阅链接在调试输出中显示为 `<redacted>`；订阅拉取出错时只报主机名，不泄露完整链接。
- 新字段全部可选，旧数据照常读取。订阅保存在设置文档 `settings/doc/proxy-subscriptions`，其中 `auto_update_hours`（自动更新间隔）和 `last_update_error`（上次失败原因）为可选字段。

- **云同步**：节点的密码、传输参数和订阅归属作为一个整体（字段 `node`）随代理同步，订阅的名称、链接、分组和自动更新间隔也会同步；上次更新时间、节点数和失败原因留在本机。上传内容用主密码加密，写入本机数据库前用本机主密钥加密。
- **`.nya` 备份**：包含节点和订阅。恢复不含订阅的旧备份时，保留本机已有的订阅。

## 打包

- sing-box 版本固定为 **1.14.6**，元数据在 `scripts/release/singbox-package.json`。
- `scripts/release/prepare_singbox.py` 从 SagerNet/sing-box 的 GitHub Release 下载压缩包，校验 SHA-256（未填写哈希时直接报错），并检查 PE 架构。
- Windows x64 和 ARM64 都已固定哈希。打包只带 `sing-box.exe` 和许可证，不带压缩包里的 `libcronet.dll`（naive 协议才用，本功能不涉及）。
- Windows 安装和卸载时会检测并提示关闭正在运行的 `NyaTerm.exe`、`nyaterm-mcp.exe`、`sing-box.exe`。
- Linux / macOS 没有自带 sing-box，需要在 `PATH` 里安装，或设置 `NYATERM_SINGBOX_BIN`。

## 代码位置

| 内容 | 文件 |
|---|---|
| 链接 / 订阅解析、选择与同步规则、生成 sing-box 配置 | `crates/nyaterm-core/src/proxy_nodes.rs` |
| 数据模型（`ProxyNodeOptions`、`ProxySubscription`） | `crates/nyaterm-core/src/models/network.rs` |
| sing-box 进程、订阅拉取、测速 | `crates/nyaterm-transport/src/singbox_proxy.rs` |
| SSH 接入 | `crates/nyaterm-transport/src/ssh_connection.rs` |
| Telnet / Raw TCP 接入 | `crates/nyaterm-transport/src/network_route.rs` |
| 订阅与测速的界面逻辑 | `crates/nyaterm-desktop/src/features/tunnels/tunnel_runtime/subscriptions.rs` |
| 订阅自动更新排期（进程级） | `crates/nyaterm-desktop/src/app_shell/controller/proxy_subscriptions.rs` |
| 代理编辑与列表界面 | `crates/nyaterm-desktop/src/features/pages/tunnels/proxy/` |
| 加密存储 | `crates/nyaterm-store/src/storage/mod.rs`、`portable.rs` |
| 云同步字段与旧版本兼容 | `crates/nyaterm-core/src/sync_schema/proxy_node.rs` |
| 云同步的本机加解密 | `crates/nyaterm-store/src/storage/cloud_sync_v4/nodes.rs` |
| 打包 | `scripts/release/prepare_singbox.py`、`singbox-package.json`、`package_native.py` |

## 已知限制

- **云同步要求所有设备都是支持节点同步的版本**：旧版本会忽略节点参数和订阅；字段合并和分类同步的新数据，旧版本会拒绝读取。
- **法语、日语、韩语、巴西葡萄牙语界面未翻译**：节点相关的约 50 条文案在这四种语言里仍是英文。
