#!/system/bin/sh
# AxKit 5 Root recovery (CVE-2026-99490 chain): one detached task, explicit stages, no force reruns.
# Only the recovery chain is swapped; the start/status/log/__worker contract and root_* keys stay unchanged.
T=/data/local/tmp
R=$T/axkit-root
LOCK=$R/lock
STATE=$R/state
LOG=$R/latest.log
ATTEMPT_MARK=$R/attempted_boot
SELF=$(CDPATH= cd -- "${0%/*}" 2>/dev/null && pwd)/${0##*/}
COMMON_DIR=$(CDPATH= cd -- "${0%/*}" 2>/dev/null && pwd)
ASSETS=$COMMON_DIR/p99490
D=$T/iq15/99490
WORK=$D/work
TOOLS=$D/tools
MANAGER_PKG=me.weishu.kernelsu
BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
NOW=$(date +%s)
UID_NOW=$(id -u)
TOKEN= PHASE=idle MESSAGE='尚未启动恢复任务' ERROR= START=0 IDENTITY= SU= TEMP=no MOD=not-loaded

clean(){ printf '%s' "$*" | tr '\r\n' '  '; }

module(){ grep -qE '^(kernelsu|vfcs_sec)[[:space:]]' /proc/modules 2>/dev/null; }

realroot(){
  IDENTITY= SU= TEMP=no
  if [ "$UID_NOW" = 0 ]; then
    # uid 0 alone can be a leftover shell; confirm the kernel actually honors root.
    GOT=$(timeout 3 /system/bin/su -c id 2>/dev/null)
    case "$GOT" in
      uid=0\(*) TEMP=yes; IDENTITY=$GOT; SU=/system/bin/su; return 0 ;;
      *)
        if [ -x /system/bin/sh ]; then
          case "$(id 2>/dev/null)" in uid=0\(*context=u:r:ksu:s0*) TEMP=yes; IDENTITY=$(id); SU=/system/bin/su; return 0 ;; esac
        fi
        ;;
    esac
  fi
  for X in /system/bin/su /data/adb/ksu/bin/su "$T/su"; do
    [ -x "$X" ] || continue
    GOT=$(timeout 3 "$X" -c id 2>/dev/null) || continue
    case "$GOT" in uid=0\(*) TEMP=yes; IDENTITY=$GOT; SU=$X; return 0 ;; esac
  done
  return 1
}

stamp(){
  STAMP= PST=
  LINE=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  set -- ${LINE##*) }
  [ "$#" -ge 20 ] || return 1
  PST=$1; shift 19; STAMP=$1
  case "$PST" in Z|X) return 1 ;; esac
  case "$STAMP" in ''|*[!0-9]*) return 1 ;; esac
}

modefile(){
  [ "$UID_NOW" != 0 ] || chown 2000:2000 "$1" 2>/dev/null
  chmod 660 "$1" 2>/dev/null
}

prepare(){
  [ -n "$BOOT" ] && [ ! -L "$R" ] || return 1
  mkdir -p "$R" 2>/dev/null || return 1
  if [ "$UID_NOW" = 0 ]; then chown 2000:2000 "$R"; fi
  chmod 770 "$R" 2>/dev/null || return 1
  [ ! -L "$STATE" ] && [ ! -L "$LOCK" ] && [ ! -L "$LOG" ]
}

readstate(){
  SAVED_BOOT= SAVED_TOKEN= SAVED_PHASE= SAVED_START=0 SAVED_MSG= SAVED_ERR=
  [ -f "$STATE" ] && [ ! -L "$STATE" ] || return 0
  while IFS='=' read -r KEY VALUE; do
    case "$KEY" in boot) SAVED_BOOT=$VALUE ;; token) SAVED_TOKEN=$VALUE ;; phase) SAVED_PHASE=$VALUE ;; start) SAVED_START=$VALUE ;; message) SAVED_MSG=$VALUE ;; error) SAVED_ERR=$VALUE ;; esac
  done < "$STATE"
  case "$SAVED_START" in ''|*[!0-9]*) SAVED_START=0 ;; esac
}

writestate(){
  PHASE=$1 MESSAGE=$2 ERROR=${3:-}
  TMP=$R/state.$TOKEN.$$
  [ ! -L "$TMP" ] && [ ! -L "$STATE" ] || return 1
  (umask 007; printf 'boot=%s\ntoken=%s\nphase=%s\nstart=%s\nmessage=%s\nerror=%s\n' "$BOOT" "$TOKEN" "$PHASE" "$START" "$(clean "$MESSAGE")" "$(clean "$ERROR")" > "$TMP") || return 1
  modefile "$TMP" && mv -f "$TMP" "$STATE"
}

locklive(){
  [ -d "$LOCK" ] && [ ! -L "$LOCK" ] || return 1
  OB= OP= OS= OT=
  if [ -f "$LOCK/owner" ]; then read -r OB OP OS OT < "$LOCK/owner"; fi
  [ -z "$OB" ] || [ "$OB" = "$BOOT" ] || return 1
  MT=$(stat -c %Y "$LOCK" 2>/dev/null)
  case "$MT" in ''|*[!0-9]*) return 0 ;; esac
  [ $((NOW-MT)) -ge 15 ] || return 0
  case "$OP" in ''|*[!0-9]*)
    MT=$(stat -c %Y "$LOCK" 2>/dev/null); case "$MT" in ''|*[!0-9]*) return 0 ;; esac
    [ $((NOW-MT)) -lt 15 ]; return ;;
  esac
  if stamp "$OP"; then [ "$STAMP" = "$OS" ]; return; fi
  [ -d "/proc/$OP" ]
}

own(){
  [ -f "$LOCK/owner" ] || return 1
  read -r OB OP OS OT < "$LOCK/owner"
  [ "$OB" = "$BOOT" ] && [ "$OT" = "$TOKEN" ]
}

owner(){
  stamp $$ || return 1
  O=$LOCK/owner.$$
  printf '%s %s %s %s\n' "$BOOT" $$ "$STAMP" "$TOKEN" > "$O" || return 1
  modefile "$O" && mv -f "$O" "$LOCK/owner"
}

unlock(){ if own; then rm -f "$LOCK/owner"; rmdir "$LOCK" 2>/dev/null; fi; }

acquire(){
  if ! mkdir "$LOCK" 2>/dev/null; then
    locklive && return 1
    mkdir "$R/reap" 2>/dev/null || return 1
    if locklive; then rmdir "$R/reap"; return 1; fi
    rm -f "$LOCK/owner"; rmdir "$LOCK" 2>/dev/null
    mkdir "$LOCK" 2>/dev/null; RC=$?
    rmdir "$R/reap"; [ "$RC" = 0 ] || return 1
  fi
  if [ "$UID_NOW" = 0 ]; then chown 2000:2000 "$LOCK"; fi
  chmod 770 "$LOCK"; owner
}

# External runners: this chain's harness/bindko/run_chain, or older 98260/43499 chains.
external(){
  EXTERNAL=0
  PS=$(/system/bin/ps -A -o PID,ARGS 2>/dev/null) || return 1
  EX=$(printf '%s\n' "$PS" | grep -E 'iq15/99490/(work/run_chain\.sh|tools/harness)|libaxreignite.*--run-payload|libcve43499root\.so.*--run-payload|own127_v6.*fake' | grep -v 'grep -E' | awk -v me="$$" '$1 != me {print $1; exit}')
  if [ -n "$EX" ]; then EXTERNAL=$EX; return 0; fi
  return 1
}

# Ensure the 12 chain files match the known-good sha256 in ASSETS; restore from the plugin copy if needed.
stage_check(){
  if [ ! -d "$ASSETS/tools" ] || [ ! -f "$ASSETS/MANIFEST.sha256" ]; then
    STAGE_ERR='插件内置恢复资产不完整（缺少 common/p99490）'
    return 1
  fi
  mkdir -p "$TOOLS" "$WORK" 2>/dev/null || { STAGE_ERR='无法创建载荷目录'; return 1; }
  cp -f "$ASSETS/tools/"* "$TOOLS/" 2>/dev/null || { STAGE_ERR='复制工具文件失败'; return 1; }
  for F in bind_table.txt p99490.txt chain.env precheck.sh ko_probe.sh pkl_gen.sh race_common.sh race_a.sh race_b.sh run_chain.sh; do
    cp -f "$ASSETS/work/$F" "$WORK/$F" 2>/dev/null || { STAGE_ERR="缺少资产 $F"; return 1; }
  done
  chmod 755 "$TOOLS/harness" "$TOOLS/bindko" "$WORK/"*.sh 2>/dev/null
  chmod 644 "$WORK/bind_table.txt" "$WORK/p99490.txt" "$WORK/chain.env" 2>/dev/null
  if ! verify_staged_hashes; then
    STAGE_ERR='载荷文件校验未通过'
    return 1
  fi
  return 0
}

verify_staged_hashes(){
  while read -r HASH REL; do
    [ -n "$HASH" ] && [ -n "$REL" ] || continue
    GOT=$(sha256sum "$D/$REL" 2>/dev/null | cut -d' ' -f1)
    [ "$GOT" = "$HASH" ] || return 1
  done < "$ASSETS/MANIFEST.sha256"
  return 0
}

# After run_chain.sh succeeds, run ksud's post-fs-data and services stages once (same as reference app).
apply_stages(){
  S=$SU
  [ -n "$S" ] || S=/system/bin/su
  timeout -k 3 90 "$S" -c '/data/adb/ksud post-fs-data </dev/null >/data/local/tmp/ksu-post-fs-data.log 2>&1' >/dev/null 2>&1
  RC_A=$?
  timeout -k 3 60 "$S" -c '/data/adb/ksud services </dev/null >/data/local/tmp/ksu-services.log 2>&1' >/dev/null 2>&1
  RC_B=$?
  echo "stages: post-fs-data rc=$RC_A services rc=$RC_B"
  [ "$RC_A" = 0 ] && [ "$RC_B" = 0 ]
}

output(){
  RUNNING=0; case "$PHASE" in starting|exploiting|loading|external_busy) RUNNING=1 ;; esac
  ELAPSED=0; [ "$START" -gt 0 ] 2>/dev/null && ELAPSED=$((NOW-START)); [ "$ELAPSED" -ge 0 ] || ELAPSED=0
  printf 'root_phase=%s\nroot_running=%s\nroot_message=%s\nroot_run_id=%s\nroot_elapsed=%s\nroot_temp=%s\nroot_module=%s\nroot_identity=%s\nroot_error=%s\nroot_log=%s\n' "$PHASE" "$RUNNING" "$(clean "$MESSAGE")" "$TOKEN" "$ELAPSED" "$TEMP" "$MOD" "$(clean "$IDENTITY")" "$(clean "$ERROR")" "$LOG"
  ATTEMPT=
  if [ -f "$LOG" ] && [ ! -L "$LOG" ]; then
    ATTEMPT=$(tail -c 8192 "$LOG" 2>/dev/null | grep -oE '== [0-9]/8 [^=]+==' | tail -1 | cut -c1-28)
  fi
  printf 'root_attempt=%s\n' "$ATTEMPT"
}

status(){
  readstate
  realroot || :
  module && MOD=loaded || MOD=not-loaded
  if locklive; then
    TOKEN=$SAVED_TOKEN START=$SAVED_START PHASE=${SAVED_PHASE:-starting} MESSAGE=${SAVED_MSG:-任务正在启动} ERROR=$SAVED_ERR
    case "$PHASE" in starting|exploiting|loading) : ;; *) PHASE=starting MESSAGE='后台任务正在初始化' ;; esac
  elif [ "$TEMP" = yes ] && [ "$MOD" = loaded ]; then
    PHASE=complete MESSAGE='Root 与 KernelSU 已就绪，无需重复恢复'
    if [ "$SAVED_BOOT" = "$BOOT" ]; then TOKEN=$SAVED_TOKEN START=$SAVED_START; fi
  elif [ "$TEMP" != yes ] && external; then
    PHASE=external_busy MESSAGE="已有恢复进程运行（PID $EXTERNAL），没有启动第二份任务"
  elif [ "$SAVED_BOOT" = "$BOOT" ]; then
    TOKEN=$SAVED_TOKEN START=$SAVED_START ERROR=$SAVED_ERR
    case "$SAVED_PHASE" in
      failed|interrupted) PHASE=$SAVED_PHASE MESSAGE=$SAVED_MSG ;;
      starting|exploiting|loading) PHASE=interrupted MESSAGE='上次任务已经结束或中断，可以检查日志后重试' ERROR='后台任务未完成' ;;
      complete) PHASE=idle MESSAGE='上次任务已完成，但当前 Root 尚未就绪，请重新检查' ;;
    esac
  elif [ -f "$ATTEMPT_MARK" ] && [ "$(cat "$ATTEMPT_MARK" 2>/dev/null)" = "$BOOT" ]; then
    PHASE=failed MESSAGE='本次开机已尝试过恢复（每次开机仅允许一次）' ERROR='请重启手机后再使用一键恢复'
  else PHASE=idle MESSAGE='重启后临时 Root 会失效，点击一次自动恢复 KernelSU'; fi
  output
}

finish(){
  writestate "$1" "$2" "${3:-}"; unlock
}

worker(){
  TOKEN=$2
  own && owner || exit 1
  readstate; START=$SAVED_START
  trap 'unlock' EXIT
  trap 'finish interrupted "任务被中断，可检查日志后重试" "进程被终止"; exit 1' HUP INT TERM

  writestate starting '正在检查当前权限与所需组件' || exit 1
  realroot || :
  if [ "$TEMP" = yes ] && module; then
    finish complete 'Root 与 KernelSU 已就绪，无需恢复'; exit 0
  fi

  if [ "$TEMP" != yes ]; then
    if external; then finish interrupted '检测到其他恢复进程，本任务没有重复执行' '已有外部任务'; exit 0; fi
    # Chain must run as uid 2000 in u:r:shell:s0 context.
    CUR_UID=$(id -u 2>/dev/null)
    CTX=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\000')
    case "$CTX" in u:r:shell:s0*) : ;;
      *) finish failed '当前执行环境不是 shell 域' "请在 AxManager 处于 Shell 权限时使用一键恢复（当前 $CUR_UID / $CTX）"; exit 1 ;;
    esac
    [ "$CUR_UID" = 2000 ] || { finish failed '当前执行身份不是 uid 2000' "请确认 AxManager 以 Shell 权限运行（当前 uid=$CUR_UID）"; exit 1; }

    if [ -f "$ATTEMPT_MARK" ] && [ "$(cat "$ATTEMPT_MARK" 2>/dev/null)" = "$BOOT" ]; then
      finish failed '本次开机已经尝试过恢复，不再重复运行' '每次开机仅允许一次；请重启手机后再点恢复'; exit 1
    fi
    PMK=$(cat "$T/p99490.poison" 2>/dev/null)
    if [ -n "$PMK" ] && [ "$PMK" = "$BOOT" ]; then
      finish failed '本次开机已被标记为不宜重试' '请重启手机后再试（内核竞态未命中）'; exit 1
    fi

    writestate loading '正在核对 99490 恢复组件' || exit 1
    if ! stage_check; then finish failed '恢复组件校验失败' "$STAGE_ERR"; exit 1; fi
    APK=$(pm path "$MANAGER_PKG" 2>/dev/null | head -1 | cut -d: -f2)
    if [ -z "$APK" ] || [ ! -f "$APK" ]; then finish failed '未安装 KernelSU 管理器' '请先安装官方 me.weishu.kernelsu 后再恢复'; exit 1; fi

    # Record attempt BEFORE starting the chain so even an unexpected exit cannot rerun in this boot.
    printf '%s\n' "$BOOT" > "$ATTEMPT_MARK.tmp" 2>/dev/null && mv -f "$ATTEMPT_MARK.tmp" "$ATTEMPT_MARK" 2>/dev/null
    modefile "$ATTEMPT_MARK"

    writestate exploiting '正在通过 CVE-2026-99490 获取临时 Root 并加载 KernelSU（每次开机一次）'
    echo "[$(date '+%F %T')] stage=exploiting chain=99490 boot=$BOOT"
    cd "$WORK" || exit 1
    /system/bin/sh "$WORK/run_chain.sh" "$MANAGER_PKG" - 2>&1
    CHAIN_RC=$?
    echo "[$(date '+%F %T')] run_chain exit=$CHAIN_RC"

    if [ "$CHAIN_RC" != 0 ]; then
      # Give module/su a short grace window only if no poison marker was written.
      W=0
      while [ "$W" -lt 10 ]; do
        realroot || :
        if [ "$TEMP" = yes ] && module; then break; fi
        W=$((W+1)); sleep 1
      done
      realroot || :
      if [ "$TEMP" != yes ] || ! module; then
        LAST_ERR=$(tail -n 4 "$WORK/chain.log" "$WORK/chain.status" 2>/dev/null | tr '\r\n' ' ' | cut -c1-200)
        finish failed '本次恢复未完成（每次开机仅一次，请勿原地重试）' "链退出码 $CHAIN_RC；${LAST_ERR:-请重启手机后再尝试}"; exit 1
      fi
    fi
  fi

  # Module may load slightly ahead of su; allow up to 15s.
  W=0
  while [ "$W" -lt 15 ]; do
    realroot || :
    [ "$TEMP" = yes ] && module && break
    W=$((W+1)); sleep 1
  done
  if ! realroot || ! module; then
    finish failed '模块加载或 Root 校验未通过' '本次开机不再自动重跑；请重启后再试'; exit 1
  fi

  writestate loading 'Root 已取得，正在补启动 KernelSU 模块阶段'
  apply_stages || echo '提示：部分启动阶段未返回成功，但 Root 与 KernelSU 模块均已可用'

  realroot || :; module && MOD=loaded || MOD=not-loaded
  if [ "$TEMP" = yes ] && [ "$MOD" = loaded ]; then
    finish complete 'Root 与 KernelSU 已就绪（CVE-2026-99490）'
  else
    finish failed '收尾后 Root 或模块状态异常' '请查看本次日志'; exit 1
  fi
}

case "${1:-start}" in
 status|-s) status; exit 0 ;;
 log)
  if [ -r "$LOG" ] && [ ! -L "$LOG" ]; then tail -c 16384 "$LOG" | tail -n 80; else echo '暂无本插件的任务日志。'; fi
  readstate
  if [ "$SAVED_BOOT" = "$BOOT" ] && [ "$SAVED_PHASE" = exploiting ] && [ -f "$WORK/chain.log" ]; then
    echo '--- 99490 链最近输出 ---'; tail -c 8192 "$WORK/chain.log" 2>/dev/null | tail -n 30
  fi
  exit 0 ;;
 __worker) [ "$#" = 2 ] && worker "$@"; exit $? ;;
 start) : ;;
 *) echo 'root_phase=failed'; echo 'root_message=不支持的操作，请使用 start、status 或 log'; exit 2 ;;
esac

realroot || :; module && MOD=loaded || MOD=not-loaded
if [ "$TEMP" = yes ] && [ "$MOD" = loaded ]; then PHASE=complete MESSAGE='Root 与 KernelSU 已就绪，没有重复执行恢复'; output; exit 0; fi
if [ "$TEMP" != yes ] && external; then PHASE=external_busy MESSAGE="已有恢复进程运行（PID $EXTERNAL），不会重复启动"; output; exit 0; fi
if [ -f "$ATTEMPT_MARK" ] && [ "$(cat "$ATTEMPT_MARK" 2>/dev/null)" = "$BOOT" ]; then
  PHASE=failed MESSAGE='本次开机已尝试过恢复（每次开机仅允许一次）' ERROR='请重启手机后再使用一键恢复'
  output; exit 0
fi
if ! prepare; then PHASE=failed MESSAGE='无法创建后台任务目录' ERROR='请检查插件执行权限'; output; exit 1; fi
stamp $$ || { PHASE=failed MESSAGE='无法读取启动进程身份'; output; exit 1; }
TOKEN=$BOOT-$$-$STAMP START=$NOW
if ! acquire; then status; exit 0; fi
writestate starting '任务已受理，正在后台启动（99490）' || { unlock; PHASE=failed MESSAGE='无法写入任务状态'; output; exit 1; }
if ! command -v setsid >/dev/null 2>&1; then finish failed '无法安全启动后台任务' '系统缺少 setsid'; output; exit 1; fi
: > "$LOG" || { finish failed '无法写入日志' '任务未启动'; output; exit 1; }
modefile "$LOG"
setsid /system/bin/sh "$SELF" __worker "$TOKEN" > "$LOG" 2>&1 < /dev/null &
PHASE=starting MESSAGE='任务已受理（99490），会自动继续加载 KernelSU；不需要再点一次'
output
exit 0
