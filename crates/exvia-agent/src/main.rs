// Copyright (c) 2026 Jia Chao
// exvia is licensed under Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//          http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

//! exvia 被控端：仅出站连接、注册上线、会话执行。

mod agent;
mod conn;

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "exvia-agent", about = "exvia agent", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// enroll once with a one-time token
    Enroll {
        /// relay address, e.g. wss://relay.example.com:8443
        #[arg(long)]
        server: String,
        #[arg(long)]
        token: String,
        /// relay certificate fingerprint (SHA-256 hex, printed by serve at startup)
        #[arg(long)]
        fingerprint: String,
        #[arg(long, default_value = "/var/lib/exvia-agent/identity.json")]
        identity: PathBuf,
        /// trusted CLI ed25519 pubkey (b64, repeatable; get via `exvia pubkey`)
        /// no key configured: agent rejects all sessions (fail-closed)
        #[arg(long = "trusted-cli-key")]
        trusted_cli_keys: Vec<String>,
        /// ws path prefix (must match relay --ws-prefix)
        #[arg(long, default_value = "/_exvia")]
        ws_prefix: String,
    },
    /// run as a daemon (load local identity, reconnect on disconnect)
    Run {
        #[arg(long, default_value = "/var/lib/exvia-agent/identity.json")]
        identity: PathBuf,
    },
    /// print a ready-to-use systemd unit (ExecStart pins the resolved identity path)
    Install {
        /// OS user that runs the agent; unit gets `User=<name>` and the default
        /// identity becomes <home>/.config/exvia/agent/identity.json
        #[arg(long)]
        user: Option<String>,
        /// identity path embedded into the generated unit; required without
        /// --user (`run`'s default /var/lib/exvia-agent/identity.json is NOT assumed)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "exvia_agent=info,warn".into()),
        )
        .init();
    let cli = Cli::parse();
    // install 是纯同步输出，不建 tokio runtime：home_for_user 里的 getpwnam
    // 依赖"进程内没有并发 passwd 查询"，runtime 的 worker 线程不碰它，但不启动
    // 更干净。
    let new_rt = || tokio::runtime::Runtime::new().expect("tokio runtime");
    let r = match cli.cmd {
        Cmd::Enroll {
            server,
            token,
            fingerprint,
            identity,
            trusted_cli_keys,
            ws_prefix,
        } => new_rt().block_on(agent::enroll(
            &server,
            &token,
            &fingerprint,
            &identity,
            &trusted_cli_keys,
            &ws_prefix,
        )),
        Cmd::Run { identity } => new_rt().block_on(agent::run(&identity)),
        Cmd::Install { user, identity } => install(user.as_deref(), identity.as_deref()),
    };
    if let Err(e) = r {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// 不带 --user 时保持旧语义：unit 归当前用户，身份路径必须显式给出。
/// 带 --user 时身份可省略，按该用户家目录推导（unit 必须自带 User=，
/// 否则 systemd 会以 root 跑 agent）。
fn install(user: Option<&str>, identity: Option<&Path>) -> anyhow::Result<()> {
    let Some(user) = user else {
        let identity =
            identity.ok_or_else(|| anyhow::anyhow!("--identity is required without --user"))?;
        println!("{}", systemd_unit(None, identity));
        return Ok(());
    };
    let home = home_for_user(user)?;
    let identity = match identity {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()),
        None => default_identity(&home),
    };
    println!("{}", systemd_unit(Some(user), &identity));
    print_install_steps(user, &identity);
    Ok(())
}

/// 该用户的 identity 缺省位置：跟着家目录走，和 CLI 的 `~/.config/exvia`
/// 约定对齐；与 `run` 的缺省路径 /var/lib/exvia-agent 不同是刻意的——
/// 多用户部署下每个用户只能写自己的家目录。
fn default_identity(home: &Path) -> PathBuf {
    home.join(".config/exvia/agent/identity.json")
}

/// passwd 里的家目录：优先 getpwnam（走 NSS，LDAP/sssd 用户也能解析），
/// 返回空指针时退回解析 /etc/passwd（无 NSS 的精简容器）。
fn home_for_user(name: &str) -> anyhow::Result<PathBuf> {
    if let Ok(c_name) = CString::new(name) {
        // SAFETY: getpwnam 返回库内静态结构，字段读完立即拷成 String，不跨
        // 调用持有；调用发生在 tokio runtime 启动前，进程内无并发 getpwnam。
        unsafe {
            let pw = libc::getpwnam(c_name.as_ptr());
            if !pw.is_null() && !(*pw).pw_dir.is_null() {
                let home = CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
                if !home.is_empty() {
                    return Ok(PathBuf::from(home));
                }
            }
        }
    }
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd")
        && let Some(home) = home_from_passwd(name, &passwd)
    {
        return Ok(home);
    }
    anyhow::bail!("user not found: {name}")
}

/// /etc/passwd 七段：name:passwd:uid:gid:gecos:home:shell。第 6 段为空
/// 视为解析失败——没有家目录就无法推导身份路径。
fn home_from_passwd(name: &str, passwd: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let mut f = line.splitn(7, ':');
        if f.next() != Some(name) {
            return None;
        }
        let home = f.nth(4)?;
        (!home.is_empty()).then(|| PathBuf::from(home))
    })
}

/// 多用户部署的操作步骤：目录归该用户（root 创建后 agent 才能写身份与
/// trusted-cli.json），enroll 用绝对身份路径，unit 落成按用户命名的服务。
/// 具体 server/指纹/令牌由部署者填，这里只给可复制的模板。
fn print_install_steps(user: &str, identity: &Path) {
    let dir = identity.parent().unwrap_or_else(|| Path::new("."));
    eprintln!();
    eprintln!("# next steps for {user} (as root):");
    eprintln!("install -d -m 700 -o {user} -g {user} {}", dir.display());
    eprintln!(
        "runuser -u {user} -- exvia-agent enroll --server <server> --fingerprint <fingerprint> --ws-prefix <prefix> --token <token> --identity {} --trusted-cli-key <cli_pubkey>",
        identity.display()
    );
    eprintln!("exvia-agent install --user {user} > /etc/systemd/system/exvia-agent-{user}.service");
    eprintln!("systemctl daemon-reload && systemctl enable --now exvia-agent-{user}");
}

// 简化取舍：用户名解析——env 优先（交互 shell 必有），缺失时按 getuid 查
// /etc/passwd（systemd/cron 等无 USER 的环境兜底）；只覆盖 Linux/Unix，unit
// 本就是 Linux 部署产物，Windows 不在此列。
fn current_user() -> String {
    for var in ["USER", "LOGNAME"] {
        if let Ok(u) = std::env::var(var)
            && !u.is_empty()
        {
            return u;
        }
    }
    let uid = unsafe { libc::getuid() };
    let uid = uid.to_string();
    // /etc/passwd 七段：name:passwd:uid:gid:gecos:home:shell
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut f = line.splitn(7, ':');
            let name = match f.next() {
                Some(n) if !n.is_empty() => n,
                _ => continue,
            };
            if f.nth(1).unwrap_or("") == uid {
                return name.to_string();
            }
        }
    }
    format!("uid-{uid}")
}

/// 单元必须可直接落盘使用：ExecStart 显式带 --identity（run 的缺省路径未必是
/// 部署者选的），User= 取 --user（缺了 systemd 默认以 root 跑）；不带 --user
/// 时保持旧语义取当前用户。相对路径按当前目录转绝对（systemd 的工作目录是
/// /，相对路径会指错）。
fn systemd_unit(user: Option<&str>, identity: &Path) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/local/bin/exvia-agent".into());
    let identity = if identity.is_absolute() {
        identity.display().to_string()
    } else {
        std::path::absolute(identity)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| identity.display().to_string())
    };
    // ReadWritePaths 必须指向真实存在的目录，否则 systemd 建命名空间时会让
    // unit 起不来：多用户部署下身份在各自家目录，沿用 /var/lib/exvia-agent
    // 在没建过该目录的机器上会直接失败。不带 --user 时保持旧输出不变。
    let (user, data_dir) = match user {
        Some(name) => (
            name.to_string(),
            Path::new(&identity)
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/var/lib/exvia-agent".into()),
        ),
        None => (current_user(), "/var/lib/exvia-agent".to_string()),
    };
    // Restart 用 on-failure：被踢（接管/版本不兼容）按设计以 0 退出等人工处理，
    // always 会 3 秒拉起，克隆机互踢与升级期重连风暴都停不下来。
    format!(
        r#"[Unit]
Description=Host Monitor
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={exe} run --identity {identity}
User={user}
Restart=on-failure
RestartSec=3
# hardening: NoNewPrivileges only. exvia is a full operations tool: file transfer
# and exec must write arbitrary real paths (incl. /home, /etc), so filesystem-wide
# read-only sandboxing (ProtectSystem=full) is deliberately not applied — write
# reach across the whole filesystem wins over that hardening layer.
NoNewPrivileges=true
ReadWritePaths={data_dir}

[Install]
WantedBy=multi-user.target"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 单元加固意图：保留 NoNewPrivileges，放弃 ProtectSystem=full
    /// （它把 /usr /boot /etc 变只读，与 put/exec 的全路径写能力矛盾）。
    /// 注释里可以解释取舍，但不得再出现 ProtectSystem 指令行。
    /// 另外断言单元可直接使用：ExecStart 带 --identity、User= 当前用户。
    #[test]
    fn unit_keeps_no_new_privileges_and_drops_protect_system() {
        let unit = systemd_unit(None, Path::new("/home/chao/exvia/agent/identity.json"));
        assert!(unit.contains("NoNewPrivileges=true"));
        // 被踢以 0 退出是设计行为，on-failure 下 systemd 不会把它拉起来
        assert!(unit.contains("Restart=on-failure"));
        assert!(
            !unit.lines().any(|l| l.starts_with("ProtectSystem")),
            "ProtectSystem directive must be gone (comment may still mention it)"
        );
        assert!(unit.contains("ReadWritePaths=/var/lib/exvia-agent"));
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Install]"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        // User= 行存在且取当前用户名（缺了 systemd 会默认以 root 跑）
        let user_line = unit
            .lines()
            .find(|l| l.starts_with("User="))
            .expect("User= line missing");
        assert_eq!(user_line, format!("User={}", current_user()));
        // ExecStart 显式带 --identity（run 的缺省路径不一定是部署者选的）
        let exec_line = unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .expect("ExecStart line missing");
        assert!(
            exec_line.contains(" run --identity /home/chao/exvia/agent/identity.json"),
            "{exec_line}"
        );
    }

    /// --user 生成的 unit 必须以该用户降权运行，身份路径原样进 ExecStart；
    /// 其余加固项与不带 --user 时一致。
    #[test]
    fn unit_for_named_user_pins_user_and_identity() {
        let identity = "/home/alice/.config/exvia/agent/identity.json";
        let unit = systemd_unit(Some("alice"), Path::new(identity));
        assert!(unit.lines().any(|l| l == "User=alice"), "{unit}");
        let exec_line = unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .expect("ExecStart line missing");
        assert!(
            exec_line.contains(&format!(" run --identity {identity}")),
            "{exec_line}"
        );
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("NoNewPrivileges=true"));
        // 多用户身份在家目录，ReadWritePaths 跟着身份目录走（否则 systemd
        // 在没建过 /var/lib/exvia-agent 的机器上会因缺路径起不了 unit）
        assert!(unit.contains("ReadWritePaths=/home/alice/.config/exvia/agent"));
    }

    /// 相对 --identity 按 cwd 转绝对：systemd 的工作目录是 /，相对路径会指错。
    #[test]
    fn unit_absolutizes_relative_identity_path() {
        let unit = systemd_unit(None, Path::new("agent/identity.json"));
        let exec_line = unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .expect("ExecStart line missing");
        let abs = std::path::absolute("agent/identity.json").unwrap();
        assert!(
            exec_line.contains(&format!("--identity {}", abs.display())),
            "{exec_line}"
        );
    }

    /// 多用户默认身份位置：家目录下的 .config/exvia/agent/identity.json，
    /// 不与 /var/lib/exvia-agent（单用户/root 部署）共用。
    #[test]
    fn default_identity_follows_user_home() {
        assert_eq!(
            default_identity(Path::new("/home/alice")),
            PathBuf::from("/home/alice/.config/exvia/agent/identity.json")
        );
    }

    /// /etc/passwd 兜底解析：按用户名精确匹配，第 6 段为家目录；空家目录与
    /// 未知用户都返回 None（上层据此报 "user not found"）。
    #[test]
    fn passwd_lookup_resolves_home_and_rejects_unknown() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                      eve:x:1:1:::/bin/sh\n";
        assert_eq!(
            home_from_passwd("alice", passwd),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(home_from_passwd("bob", passwd), None);
        assert_eq!(home_from_passwd("eve", passwd), None);
        // 前缀相同的用户名不能被误匹配
        assert_eq!(home_from_passwd("ali", passwd), None);
    }
}
