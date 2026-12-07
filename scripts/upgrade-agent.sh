#!/bin/sh
# exvia agent RPM 升级脚本：三个包单事务升级 + 120 秒 deadman 看门狗。
#
# 适用场景：已用 RPM 三件套（exvia / exvia-agent / exvia-relay）部署，手头有
# 同版本的新三个包，需要替换二进制并重启 agent 服务。首次安装、跨 minor 的
# 不兼容升级不适用（跨窗口要重新 enroll，见 docs/operations.md 的升级一节）。
#
# 为什么三个包同一事务：exvia-agent / exvia-relay 用
# Requires: %{name} = %{version}-%{release} 钉住主包版本，分开升级会出现子包与
# 主包版本错配，rpm 依赖检查会直接拒绝。一次 rpm -Uvh 保证三者同时落版。
#
# 为什么 --nosignature：Fedora 系默认 %_pkgverify_level all 会拒绝无签名包。
# 本仓库的发布包未签名，完整性由 Release 附带的 SHA256SUMS 锚定——下载后先
# 核对校验和，再运行本脚本。
#
# deadman：升级前拉起一个后台看门狗，120 秒后检查服务是否 active；不 active
# 就删除新二进制、放回 /tmp 下的旧备份并重启。留 120 秒是给 systemd 重启与
# agent 首连/退避留余量，太短会把正常的慢启动误判成失败。日志追加到
# /root/exvia-upgrade.log。
#
# 回滚：
#   1. 二进制级（deadman 自动做，也可手工）：rm /usr/bin/exvia-agent 后把
#      /tmp/exvia-agent.pre-upgrade.bak 拷回，再 systemctl restart <service>。
#      先 rm 再拷是为了绕开运行中二进制的 ETXTBSY（直接覆盖会失败）。
#   2. 包级：用旧 RPM 跑 rpm -Uvh --oldpackage（rpm 数据库回到旧版本）。
#      /tmp 下的 .bak 只是二进制快照，rpm 数据库不会因它回退。
#
# 用法：upgrade-agent.sh <exvia-main.rpm> <exvia-agent.rpm> <exvia-relay.rpm> [service]
#   service 默认 exvia-agent。

set -eu

usage() {
    echo "用法: $0 <exvia-main.rpm> <exvia-agent.rpm> <exvia-relay.rpm> [service]" >&2
    exit 2
}

die() {
    echo "错误: $*" >&2
    exit 1
}

[ "$#" -ge 3 ] || usage
MAIN_RPM=$1
AGENT_RPM=$2
RELAY_RPM=$3
SVC=${4:-exvia-agent}

[ "$(id -u)" -eq 0 ] || die "需要 root（rpm 安装与 systemctl 操作）"
command -v rpm >/dev/null 2>&1 || die "缺 rpm 命令（dnf install rpm）"
command -v systemctl >/dev/null 2>&1 || die "缺 systemctl"

for f in "$MAIN_RPM" "$AGENT_RPM" "$RELAY_RPM"; do
    [ -f "$f" ] || die "找不到 RPM: $f"
done

# 包名按位置校验：三个包混放时最容易被装反，先看元数据再动系统。
check_pkg() { # $1=rpm 路径 $2=期望包名
    got=$(rpm -qp --qf '%{NAME}\n' "$1" 2>/dev/null) || die "无法读取 RPM 元数据: $1"
    [ "$got" = "$2" ] || die "包名不符: $1 是 $got，应为 $2"
}
check_pkg "$MAIN_RPM" exvia
check_pkg "$AGENT_RPM" exvia-agent
check_pkg "$RELAY_RPM" exvia-relay

systemctl cat "$SVC" >/dev/null 2>&1 || die "服务不存在: $SVC（先安装并 enable）"

# 备份在升级前完成；缺任何一个都说明当前安装不完整，直接中止（未做任何改动）。
for b in exvia exvia-agent exvia-relay; do
    [ -f "/usr/bin/$b" ] || die "/usr/bin/$b 不存在，当前安装不完整，中止"
    cp -a "/usr/bin/$b" "/tmp/$b.pre-upgrade.bak"
done

LOG=/root/exvia-upgrade.log
AGENT_BAK=/tmp/exvia-agent.pre-upgrade.bak
: >>"$LOG"

# 看门狗必须在 rpm 之前启动：新二进制一上线就可能起不来，等待窗口从升级开始
# 计时。nohup + 重定向让它在脚本退出后继续跑；位置参数经 sh -c 显式传入，
# 避免拼字符串。
echo "$(date '+%F %T') upgrade: deadman armed (service=$SVC, rollback=$AGENT_BAK)" >>"$LOG"
nohup sh -c '
    sleep 120
    if systemctl is-active --quiet "$1"; then
        echo "$(date "+%F %T") deadman: $1 active, upgrade confirmed" >>"$2"
        exit 0
    fi
    echo "$(date "+%F %T") deadman: $1 not active, restoring $3" >>"$2"
    if rm -f /usr/bin/exvia-agent && cp -a "$3" /usr/bin/exvia-agent; then
        echo "$(date "+%F %T") deadman: old exvia-agent restored" >>"$2"
    else
        echo "$(date "+%F %T") deadman: restore FAILED, manual rollback needed" >>"$2"
    fi
    systemctl restart "$1" >>"$2" 2>&1
' sh "$SVC" "$LOG" "$AGENT_BAK" >>"$LOG" 2>&1 &
DEADMAN_PID=$!

echo "升级三件套（单事务）:"
echo "  $MAIN_RPM"
echo "  $AGENT_RPM"
echo "  $RELAY_RPM"
if ! rpm -Uvh --nosignature "$MAIN_RPM" "$AGENT_RPM" "$RELAY_RPM"; then
    # rpm 事务失败时数据库不落版，旧二进制与旧服务都还在；撤掉看门狗再退出，
    # 避免日志里留下一条毫无意义的 "upgrade confirmed"。
    kill "$DEADMAN_PID" 2>/dev/null || true
    die "rpm 升级失败，未改动现有安装（旧服务仍在运行）"
fi

systemctl restart "$SVC" || die "重启 $SVC 失败（deadman 到点会回滚旧 exvia-agent）"

sleep 2
echo
echo "新版本: $(/usr/bin/exvia-agent --version 2>&1 || echo '执行 exvia-agent --version 失败')"
if systemctl is-active --quiet "$SVC"; then
    echo "服务 $SVC 已 active。"
else
    echo "警告: $SVC 未 active；若 120 秒内仍起不来，deadman 会回滚旧 exvia-agent 并重启。" >&2
    exit 1
fi

echo "deadman (pid $DEADMAN_PID) 仍在计时，最终结论稍后写入 $LOG；"
echo "确认 120 秒窗口内服务持续 active 才算升级完成。"