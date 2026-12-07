# 变更记录

版本号在 `Cargo.toml` 的 `[workspace.package]`，三端共用。兼容窗口见
`docs/operations.md`：major 相同、minor 相差不超过 1，且不低于 `MIN_COMPAT_MINOR`。

## 0.2.1 — 多用户部署、升级脚本与 macOS 产物

patch 版本：无协议变化，混合版本窗口仍按 operations.md 的 minor 规则；不带
`--user` 的 `install` 输出内容与 0.2.0 一致。

- CLI：profiles（多中继环境切换）。`exvia --profile <name> ...` 或
  `EXVIA_PROFILE=<name>` 把 `client.json` / `aliases.json` / `machines.json` /
  `known_agents.json` 隔离到 `<配置目录>/profiles/<name>/`；默认 profile 仍是顶层
  目录，行为与旧版完全一致、零迁移。`cli-identity.json` 始终由所有 profile 共享，
  切换 profile 不换 CLI 公钥；`--encrypt` 只封共享身份，解封后与顶层身份不一致
  会硬报错，绝不用错钥。该功能在 0.2.0 之后的提交里已实现，版本号随本次 patch
  一并发布。
- agent：`exvia-agent install --user <name>` 为指定 OS 用户生成 unit：带
  `User=<name>`，身份默认取 `<home>/.config/exvia/agent/identity.json`（用户不
  存在时明确报错）。unit 仍输出到 stdout 可直接落盘，stderr 追加目录创建、
  enroll 与 systemd 启用的现成命令。不带 `--user` 时 `--identity` 仍必填。
- 运维：新增 `scripts/upgrade-agent.sh`——三个 RPM 单事务升级（子包钉主包版本），
  升级前拉起 120 秒 deadman 看门狗：服务未 active 时回滚旧 `exvia-agent` 二进制
  并重启，日志写 `/root/exvia-upgrade.log`；旧二进制备份在
  `/tmp/*.pre-upgrade.bak`。
- 发布：新增 `aarch64-apple-darwin`（macOS arm64）产物——裸二进制 tar.gz +
  按腿命名的 `SHA256SUMS-darwin-aarch64`，与 Linux 产物汇入同一 Release。该腿
  **非阻塞**：账户没有 macOS runner 时作业跳过，不拖住 Linux 三架构发布；
  macOS 二进制也可按 README 本地构建。
- 依赖安全：serde_json 1.0.157（RUSTSEC-2026-0649 RawValue 校验跳过 /
  RUSTSEC-2026-0650 深层嵌套输入栈溢出）。

## 0.2.0 — 安全与韧性集中加固

升级注意（升次版本号的理由，升级后行为有变化）：

- CLI 对没连过的机器默认拒绝首连：交互终端当场确认指纹；脚本用 `exvia known add`
  带外锚定，或设 `EXVIA_ACCEPT_FIRST_SEEN=1`（等价旧的静默放行）。
- trust 白名单分两级：enroll 钥是管理钥；`trust add` 新增的默认是操作钥（只能跑
  会话），`trust add --admin` 提权。增删白名单要求管理钥发起，删掉最后一把管理钥
  会被拒绝。旧格式文件迁移后全部视为管理钥，存量部署行为不变。
- 新签发的 enroll 令牌默认 30 分钟过期（`--ttl-minutes` 可调，0 为不过期）；
  存量令牌不受影响。
- `exec` 开始转发本地 stdin（单目标；批量维持不转发），EOF 半关闭与 ssh 一致。
- agent 生成的 systemd unit 改为 `Restart=on-failure`：被踢或版本不兼容退出后不再
  被 3 秒拉起。

安全与信任：

- CLI 首连不再静默信任，中继无法借"介绍"冒充未连接过的机器。
- Noise 记录头分片到达不再 panic（此前中继可对任意会话确定性触发，大流量传输下
  诚实转发也会自然命中）。
- 未认证连接无法再用超大登录字段灌爆审计表（截断 + 每连接一条 + 版本拒绝即断开）；
  argon2 校验挪出 worker 线程并限并发。
- 私钥与身份文件原子落盘（临时文件 + fsync + rename）；证书半套文件拒绝启动而非
  静默重生成换指纹。
- 协议消息增加未知取值兜底，滚动升级不再互相断连；中继删除机器后 agent 会收到
  明确原因，不再无限盲目重连。
- 白名单文件损坏拒绝启动；agent 会话日志记录命中的钥指纹、会话类型、用户与时长。
- 展示边界统一过滤控制字符（`ls` 字段、错误原因、审计表格与导出）。

韧性与运维：

- agent：PTY 粘贴大文本不再卡死会话；SIGTERM/SIGINT 优雅收尾（exec 子进程组必死）；
  建连 10s 超时 + TCP keepalive（半开链路约两分钟内被发现）；enroll 先预检身份路径
  再核销令牌；心跳 20–55s 随机抖动。
- relay：busy_timeout 前置并校验、心跳落库 30s 节流、每帧 DB 写挪到阻塞线程池。
- cli：`forward` 的 -R 走独立队列，混用 -L/-R 不再互相抢流；建连 10s 超时。
- 指标新增登录失败 / 会话被拒 / 会话总数计数器；`/healthz` 探测数据库，坏库回 503。
- 依赖安全（修复时抬高工具链地板 1.85 → 1.89，1.82 兼容由 msrv-1.82 分支继续承担）：
  curve25519-dalek 5.1.0（RUSTSEC-2026-0620，AVX-512 标量乘法）、rusqlite 0.43 /
  libsqlite3-sys 0.40（RUSTSEC-2026-0459，SQLite CVE-2026-119375）、snow 0.10.3、
  x25519-dalek 3.0.0、ed25519-dalek 3.0.0。time 保持 0.3.55（RUSTSEC-2026-0009
  的命中面是 RFC 2822 解析，本仓库无解析调用，升级仅为顺路）。
- 工程：CI 跑 e2e 与 cargo audit、action 固定到 commit SHA、发布产物带 SHA256SUMS；
  release 构建开 LTO 与溢出检查；依赖 time 0.3.55（RUSTSEC-2026-0009），
  rustls-pemfile 迁出（axum-server 的传递依赖除外）。

已知边界（新增）：旧 CLI 对新 agent 的 `exec` 转发大段 stdin 会被旧 agent 的流控
窗口卡住（旧 agent 不读 exec 入站流），混跑窗口期避免该用法。

## 0.1.0 — 首个发布

能力：

- 终端：真 PTY（vim/htop/resize）、`exec` 退出码透传、`--timeout` 超时 kill、
  `exec -t` 强制远端 PTY、逗号分隔多机并发执行。
- 文件：60000B 分块 + SHA-256 校验 + ACK 流控 + 临时文件原子落盘；`--resume`
  断点续传（分片留在目标旁边，收尾仍以整文件哈希为准）；`put -r` / `get -r`
  整树传输（保留权限位与 mtime、还原空目录、不跟随符号链接、拒绝写穿 symlink）；
  `put` 多源/通配符、多机分发，`get` 远端尾分量通配。远端相对路径与 `~` 以
  agent 用户家目录为基准（与交互 shell 的 cwd 约定一致）；`get` 本地目标是
  目录时自动补远端文件名，`put` 远端目标以 `/` 结尾时自动补本地文件名，
  路径不存在在传输开始前给出确切报错。
- 转发：`-L` / `-R` 均可重复，半关闭语义与 ssh 一致；真实 ssh 客户端过隧道验证过。
- 治理：会话票据（60s TTL + 一次性 nonce，agent 独立验签）、`trust list/add/rm`
  在线扩容白名单、`known` 台账、`sessions` / `close`、审计查询与 CSV/JSONL 导出、
  metrics 端点（只许绑回环，默认关闭）。
- 韧性：控制面有界背压、CLI 心跳 + 90s 空闲超时、断线指数退避重连、未认证连接
  15 秒绝对期限、滚动升级窗口 N 与 N-1 互通。
- 公网加固：未认证连接配额（每 IP 16 / 全局 128，超限 429，认证即释放）；WS
  控制消息 1MB 帧上限；登录失败按用户名分桶递增延迟（60s 窗口、封顶 5s）且
  查无此人走等值 argon2 校验（响应时间不透用户名存在性）；relay 生产代码
  零 unwrap（clippy 闸门强制，与 agent/CLI 同一纪律）。
- 凭证：自签证书默认 3650 天（`--cert-validity-days`，仅作用于新证书），到期前
  30 天告警；管理员令牌超 365 天提示轮换。

安全模型：中继按"随时被攻陷"设计——三端指纹固定、会话票据由 CLI 私钥签名、
agent 侧白名单独立验签，中继既读不到明文也伪造不了授权。

已知边界（设计取舍，不是欠账）：中继带宽即全系统吞吐上限；单中继无 HA；依赖
NTP（报错会自诊断）；无 fuzz/第三方密码学审计；中继可见元数据（谁在线、何时
开了什么会话、传了多少字节）。P2P 打洞在验证环境的真实网络形态下实测不可行，
不纳入路线；中继带宽不足时升带宽是正道。
