# Hive

> **一台服务器，多个互不可见的租户。** 面向转售/多租户的 Xray（VLESS/REALITY）+ Hysteria2 面板，内置管理员子面板、按租户总流量配额，以及进程级隔离。

> **Hive** —— 一个年轻但可用的项目。核心功能（多租户隔离、按租户配额、VLESS/REALITY + Hysteria2）已经稳定并在实际使用；细节仍有打磨空间。欢迎提 Issue 和 PR。

[English](README.md)

---

## v1.1.2

Limit 租户面板的暂停和恢复按目标状态执行，并按请求编号去重。服务操作失败时显示错误并尝试恢复原配置。节点操作局部刷新，节点上下行随总配额一起更新。主面板和租户面板均显示 v1.1.2。

## v1.1.1

添加、暂停、恢复和删除用户时，通过本机 Xray 接口更新 VLESS 用户并核对生效名单。面板只刷新受影响的用户行，同一请求编号重复提交只执行一次。已安装早期 v1.1.1 的用户请重新执行升级命令。

## 为什么是 Hive

通用面板（3x-ui、Marzban）都是**单管理员**或**共享核心的多用户**：所有管理员/客户端跑在同一个 Xray 进程、同一份配置里。Hive 面向**转售 / 多租户**场景：把一台服务器切成**多个互不可见的租户**，每个租户拥有**独立的面板地址、独立的代理进程、独立总配额**。

- **3x-ui** — 单管理员；“多节点”= 管理**别的** 3x-ui 实例。
- **Marzban** — 共享 Xray 核心、以“用户”为中心、多管理员（WIP）。
- **Hive** — 每个租户**独立的 Xray/Hysteria2 进程**、独立的面板地址（随机端口+路径）+ **代理进程级隔离**（systemd 沙箱 + 非 root + 窄接口 root helper）+ **总配额**（达额自动停用）。

## 功能

- **主面板（admin）**：系统状态、VLESS（REALITY）节点、Hysteria2 节点、中转、终端用户管理、按用户流量、ufw 防火墙卡片、二维码 / 分享链接 / Clash-YAML 导出。
- **Limit 多租户面板**：每个租户有**自己的面板地址**（**随机端口 + 随机路径**，凭据与数据相互隔离），由一个多租户 Web 进程统一提供服务；每个租户管理**自己的** VLESS/Hysteria2/中转节点与客户端，带**总流量配额**。
- **配额**：租户达总配额后其全部节点自动停用。
- **总开关**：一键暂停/恢复**全部** limit 服务。
- **节点控制**：所有节点（含安装时自动创建的两个）都可以暂停和删除。
- **每租户独立实例**：每个租户的 Xray 跑在**独立进程**里（`limit-xray@<租户>`，独立配置 + 独立统计 API），每个 Hysteria2 节点也是独立进程 —— 一个租户（或某个协议）挂了不会拖垮其它。主面板系统状态卡片也可分别重启主 VLESS 与 Hysteria2 进程。
- **HTTPS 面板**：两个面板都用自动生成的自签证书提供 TLS；浏览器会提示一次证书不受信任。
- **隔离优先**：各租户的代理都跑在独立、沙箱化的进程里（暴露分低至 **1.9–4.0**）；租户 Web 进程以**非 root** 运行，特权动作只经**窄接口 root helper**。
- **默认即最佳实践，可选项更少。** 大部分节点配置都预置为高可靠性参数：VLESS 固定 REALITY + TCP，密钥自动生成、SNI/目标域名随机；Hysteria2 用自签证书、SNI 随机；端口自动选取、中转自动 TCP+UDP。实际只要给节点起个名字——没有别的要调，几秒就能建好一个可用节点。
- **一个端口可两用。** VLESS 节点**同时支持 TCP 与 UDP**（只是“支持”，需要时才走 UDP），Hysteria2 只走 UDP —— 所以两者可以安全地**共用同一个端口号**，面板不会判成冲突。
- **防火墙自动维护。** 节点端口按协议自动放行并对账 —— VLESS 走 `tcp+udp`、Hysteria2 走 `udp`、中转走 `tcp+udp`，均覆盖 **IPv4 与 IPv6**；增删节点只增删仍需要的规则，暂停不动防火墙。
- **调整租户配额**：在主面板的 limit 卡片即可操作 —— 调到低于已用量立即停用该租户，调回去即恢复。

## 安装

一行命令，在全新的 **Debian/Ubuntu** VPS（root）上执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh)
```

会安装 Xray-core、Hysteria2、主面板和多租户（limit）面板，并打印 `https://` 地址、随机路径与生成的账号密码。证书是自签的，浏览器会提示一次不受信任，这是预期的。

再次执行同一条命令即可原地更新（节点、用户、租户、端口、路径与账号密码都会保留）；也可以用它安装的快捷命令：

```bash
hive
```

卸载：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh) uninstall
```

## 版本

- **v1.0.9** — 当前版本：修复用户流量统计丢失——当 VLESS 用户与 Hysteria2 用户同名时，两边的计数器会互相覆盖（`dict.update` 用 hy2 的小计数盖掉了 xray 的值），导致这些用户的总流量一直不增长。现在 Hysteria2 的计数单独存放在 `<用户名>_hy2`，用户列表会合并两个来源，清零/删除用户时也会一并处理 `_hy2` 条目。
- **v1.0.8** —— ufw 卡片新增独立的「备注」列（来源列不再显示行内的 `# comment`），备注可用 ✓ / × 就地编辑（Enter 保存、Esc 取消）。ufw 以 `Rule updated` 原地生效，规则编号不变、端口不中断。列宽重新分配（来源列按完整 IPv6 地址定宽、备注列 190px、操作列不换行），面板宽度从 1080px 调整为 1320px。
- **v1.0.7** —— 部署脚本在重启 xray 前会先把 `fwd.json` 里的转发（dokodemo）隧道同步进 xray 配置，因此重启/更新后隧道不会因为 inbound 没写而没拉起。
- **v1.0.6** —— 上一版本：没有任何用户绑定的 Hysteria2 节点不再无限重启。生成的节点配置始终带一个可用的 `auth.userpass`（空的 userpass 会被 hysteria 直接拒绝），而「已启用但无人绑定」的节点会被保持停止，而不是被 systemd 反复拉起——在面板里给它绑定用户即可自动启动。现有节点配置不受影响。
- **v1.0.5** —— 伪装 / REALITY / Hysteria2 的 SNI 池换成 **50 个经过验证的目标**（每个实测支持 TLS 1.3 + HTTP/2，且都不被墙；旧列表里还留着 google/apple/wikipedia/netflix 这类不该用的）；修复 **xray 首次启动失败**（`open /usr/local/etc/xray/config.json: permission denied`）——把 `/usr/local/etc/xray` 目录对服务所运行的非特权用户 `nobody` 保持可进入。已装机器保留现有 SNI 与密钥，新池只作用于新装与新创建的节点。
- **v1.0.4** —— 中转规则改用随机 id（字母+数字），删了重建不再沿用旧流量统计；删除中转时清空对应计数。
- **v1.0.3** —— 修复「调整配额」弹窗的「取消」按钮无法关闭。
- **v1.0.2** —— 防火墙按协议自动对账（VLESS→`tcp+udp`、Hysteria2→`udp`、中转→`tcp+udp`，均 IPv4+IPv6）；limit 卡片新增「调整配额」；修复手动放行 tcp+udp 的无类型规则。
- **v1.0.1** —— 表述更清晰（VLESS 承载 TCP+UDP）、移除未用的 WebSocket/gRPC/xhttp、端口按协议判定、补充 IPv4/IPv6 与共享 base 端口文档。
- **v1.0.0** —— 首个公开版本（原 v1.10）。

安装**指定版本**：在命令末尾加上版本号即可：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh) v1.0.0
```

已安装的话：

```bash
hive v1.0.0
```

不带版本号则安装/更新到最新（`main`）。

## 安全说明

- **账号密码随机且哈希存储。** 安装时随机生成用户名+密码，只在 `/opt/xray-viewer/panel_auth.json`（0600）里保存加盐 **PBKDF2** 哈希，绝不写进源码；可在面板内修改密码。
- **面板走 HTTPS**（自签证书；`Secure` cookie + HSTS），口令不再明文传输。
- **不重置防火墙。** 安装脚本只**追加**规则：始终保留它探测到的 SSH 端口（来自 `sshd_config` 和当前会话），并放行 `443` 与面板端口；只有显式传 `--reset-firewall` 才会清空 ufw。
- **Hysteria2 固定版本并校验。** 二进制取自官方 `apernet/hysteria`，并按脚本内置的 SHA256 校验。
- **租户隔离**：每个租户跑在自己独立的 **Xray 进程**（`limit-xray@<租户>`）与独立的 Hysteria2 进程里，均在 systemd 沙箱中；租户 Web 进程非 root，只能通过 `limit-helper` 操作自己的单元/端口。
- **敏感文件不再全局可读。** 主 Xray 配置（含 REALITY 私钥、UUID）为 `0640 root:xrayconf`、主 Hysteria2 证书为 `0640 root:hy2main`，租户用户读不到主节点密钥。
- **root helper 只碰租户端口。** `limit-helper` 拒绝放行/重定向租户段（`21000–49999`）以外的端口（唯一例外是它自己的 base 端口，仅作重定向目标），即使租户面板被攻破也无法碰 `22`、`443` 或面板端口。
- **伪装随机化。** REALITY 目标 / 证书 CN / Hysteria2 SNI 每次安装从 **50 个经过验证的站点**里随机选取——每个都实测支持 TLS 1.3 + HTTP/2，且都不被墙，因此 SNI 不会成为链路短板（可用 `HIVE_MASQ=…` 覆盖），也避免所有部署同一特征。

## 架构

```
             ┌────────────────────────── 主面板 (xray-viewer, root, 沙箱) ──────────────────────────┐
 浏览器 ───► │  管理主 xray + hysteria2 + 中转 + 用户 + ufw · “limit用户”卡片                          │
             └───────────────┬───────────────────────────────────────────────┬─────────────────────┘
                             │ 共享数据 tenants.json (flock)                   │ 开关（启停）
                             ▼                                                 ▼
             ┌──────────── limit 面板 (limit-viewer, 用户 limitpanel, 沙箱) ─────────────┐
 租户 ─────► │  按“请求端口 + 路径”区分租户 · 写配置                                        │
 (独立端口)  │        │                                                                     │
             └────────┼─────────────────────────────────────────────────────────────────────┘
                      │ 特权调用（systemctl / ufw / iptables）经 unix socket
                      ▼
             ┌──────── limit-helper (root, 窄白名单接口) ────────┐
             └───────────────────────────────────────────────────┘
                      │
        ┌─────────────┴─────────────┐
        ▼                           ▼
   limit-xray@<租户>        limit-hysteria@<节点>   ← 每租户 / 每 hy2 节点各一个进程
```

**所有租户面板端口其实只是同一个共享 base 端口。** 每个租户的**随机端口只是“虚拟入口”**：由 iptables `REDIRECT`（`nat/PREROUTING` + `nat/OUTPUT`）把它改写成那个唯一在监听的共享 base 端口。所以**只需放行 base 端口**，且由一个 Web 进程按“请求端口 + 路径”服务所有租户。

## 网络（IPv4 / IPv6）

生成的分享链接 / 二维码 / Clash-YAML 用的是公网 IPv4 地址，但服务端 IPv4 与 IPv6 都支持 —— 同一个节点，客户端走 IPv4 或 IPv6 都能用

## 隔离一览

`systemd-analyze security` 暴露分（越低越好）：

| 单元 | 之前 | Hive |
|---|---|---|
| xray（主） | 9.6 UNSAFE | **2.2 OK** |
| xray-viewer（主面板） | 9.6 | **4.0 OK** |
| limit-viewer | 7.8 EXPOSED | **3.5 OK**（非 root） |
| limit-xray@<租户> | 7.2 | **2.2 OK** |
| hysteria 节点 | — | **1.9 OK** |

## 依赖

- Debian/Ubuntu、root、systemd。
- Python 3 + gunicorn + flask（脚本自动安装）。
- Xray-core 与 Hysteria2（脚本自动安装）。

## 许可

[MIT](LICENSE)
