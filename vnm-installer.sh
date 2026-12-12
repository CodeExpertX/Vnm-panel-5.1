#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════════════
#
#   ██╗   ██╗███╗   ██╗██╗  ██╗██╗   ██╗  ————— VNM PANEL —————
#   ██║   ██║████╗  ██║██║ ██╔╝██║   ██║   Virtualization Management Panel
#   ██║   ██║██╔██╗ ██║█████╔╝██║   ██║   Made by Immortal
#   ██║   ██║██║╚██╗██║██╔═██╗██║   ██║
#   ╚██████╔╝██║ ╚████║██║  ██╗╚██████╔╝  https://github.com/nishant1477/vnm-panel3.0
#    ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝
#
#   ╔════════════════════════════════════════════════════════════════════╗
#   ║              VNM UNIFIED INSTALLER  ·  panel + node agent          ║
#   ╠════════════════════════════════════════════════════════════════════╣
#   ║  ONE script, TWO jobs:                                             ║
#   ║    • Control Panel   — the web panel (this server)                  ║
#   ║    • Node Agent      — a VM/container worker for an existing panel  ║
#   ║    • All-in-One      — panel + local node agent on this host        ║
#   ║                                                                      ║
#   ║  Smart service manager detection:                                    ║
#   ║    systemd  →  systemd unit (boot-enabled, auto-restart)             ║
#   ║    SysV     →  /etc/init.d LSB service (update-rc.d / chkconfig)     ║
#   ║    OpenRC   →  OpenRC service (rc-update)                            ║
#   ║    none     →  standalone (pidfile + @reboot crontab + ctl script)   ║
#   ║                                                                      ║
#   ║  Full terminal FX: truecolor gradients, animated banner,             ║
#   ║  spinners, progress bars, typewriter, arrow-key menu.                ║
#   ║  (auto-downgrades on dumb pipes: curl | bash stays clean)            ║
#   ╚════════════════════════════════════════════════════════════════════╝
#
#   ─── USAGE ───────────────────────────────────────────────────────────────
#   Interactive (the fun way — arrow-key menu, defaults everywhere):
#       sudo bash vnm-installer.sh
#
#   One-liner from GitHub:
#       curl -fsSL https://raw.githubusercontent.com/nishant1477/vnm-panel3.0/main/vnm-installer.sh | sudo bash
#
#   Fully scripted (no prompts — for automation / curl | bash):
#       sudo VNM_ROLE=panel  bash vnm-installer.sh
#       sudo VNM_ROLE=node VNM_PANEL_URL=https://panel.example.com \
#            VNM_TOKEN=vnm_agent_1_... bash vnm-installer.sh
#       sudo VNM_ROLE=all    bash vnm-installer.sh
#       sudo VNM_ROLE=manage bash vnm-installer.sh            # status menu
#
#   CLI flags (same power as env vars):
#       bash vnm-installer.sh --role panel --port 8080 --mode auto
#       bash vnm-installer.sh --role node --panel-url https://p.example.com \
#                            --token vnm_agent_1_xxx
#       bash vnm-installer.sh --version | --help | --uninstall-panel
#
#   Options (env / flags):
#     VNM_ROLE        panel | node | all | manage      (or ask interactively)
#     VNM_MODE        auto | systemd | service | standalone
#     VNM_PANEL_URL   panel address for a node-agent install
#     VNM_TOKEN       agent token issued by the panel
#     VNM_SOURCE      local dir / .zip / .tar.gz of the panel source
#     INSTALL_DIR     panel location     (default /opt/vnm-panel, rootless ~/.vnm-panel)
#     PORT            panel port         (default 8080)
#     NODE_MAJOR      Node.js major      (default 22)
#     VNM_SKIP_QEMU   1 = skip QEMU/KVM packages
#     VNM_SKIP_FW     1 = skip firewall rule
#     VNM_FX          high | low | off   (terminal effects; default auto)
#     VNM_FX_FAST     1 = skip long animations (CI / slow terminals)
#
#   Without root the installer switches to a ROOTLESS layout automatically
#   (~/vnm-panel, ~/vnm-agent, standalone mode) — for Codespaces, containers
#   and shared hosts.
# ════════════════════════════════════════════════════════════════════════════
set -uo pipefail

VNM_VERSION="3.5.2"
VNM_INSTALLER_REV="1"
REPO_URL_DEFAULT="https://github.com/CodeExpertX/Vnm-panel-5.1"

# ─────────────────────────────────────────────────────────────────────────────
# 0. CLI flags → env vars (everything can be driven either way)
# ─────────────────────────────────────────────────────────────────────────────
usage() {
  if [ -r "${BASH_SOURCE[0]:-}" ]; then
    sed -n '2,60p' "${BASH_SOURCE[0]}" | sed 's/^#//;s/^ //'
  else
    cat <<'USAGE_EOF'
vnm-installer — VNM Panel unified installer (panel + node agent)

  sudo bash vnm-installer.sh                                    interactive menu
  sudo VNM_ROLE=panel   bash vnm-installer.sh                   control panel
  sudo VNM_ROLE=node VNM_PANEL_URL=... VNM_TOKEN=... bash ...   node agent
  sudo VNM_ROLE=all     bash vnm-installer.sh                   panel + local agent
  sudo VNM_ROLE=manage  bash vnm-installer.sh                   status/start/stop/upgrade/uninstall

Options: VNM_MODE=auto|systemd|service|standalone  VNM_SOURCE=<dir|zip>
         INSTALL_DIR=  PORT=  VNM_SKIP_QEMU=1  VNM_SKIP_FW=1  VNM_FX=high|low|off
Flags:   --role --mode --panel-url --token --source --dir --port --skip-qemu
         --skip-fw --yes --fx --version --help --uninstall
USAGE_EOF
  fi
  exit 0
}
while [ $# -gt 0 ]; do
  case "$1" in
    --role)          VNM_ROLE="${2:-}"; shift 2 ;;
    --mode)          VNM_MODE="${2:-}"; shift 2 ;;
    --panel-url)     VNM_PANEL_URL="${2:-}"; shift 2 ;;
    --token)         VNM_TOKEN="${2:-}"; shift 2 ;;
    --source)        VNM_SOURCE="${2:-}"; shift 2 ;;
    --dir)           INSTALL_DIR="${2:-}"; shift 2 ;;
    --port)          PORT="${2:-}"; shift 2 ;;
    --node-major)    NODE_MAJOR="${2:-}"; shift 2 ;;
    --skip-qemu)     VNM_SKIP_QEMU=1; shift ;;
    --skip-fw)       VNM_SKIP_FW=1; shift ;;
    --yes|-y)        VNM_YES=1; shift ;;
    --fx)            VNM_FX="${2:-}"; shift 2 ;;
    --version|-v)    echo "vnm-installer ${VNM_VERSION} (rev ${VNM_INSTALLER_REV}) — VNM Panel ${VNM_VERSION}"; exit 0 ;;
    --help|-h)       usage ;;
    --uninstall)     VNM_ROLE="uninstall"; shift ;;
    --uninstall-panel) VNM_ROLE="uninstall"; VNM_UNINSTALL_TARGET="panel"; shift ;;
    --uninstall-node)  VNM_ROLE="uninstall"; VNM_UNINSTALL_TARGET="agent"; shift ;;
    *) printf '\033[31mUnknown option: %s — try --help\033[0m\n' "$1" >&2; exit 2 ;;
  esac
done

VNM_ROLE="${VNM_ROLE:-}"
VNM_MODE="${VNM_MODE:-auto}"
VNM_PANEL_URL="${VNM_PANEL_URL:-}"
VNM_TOKEN="${VNM_TOKEN:-}"
VNM_SOURCE="${VNM_SOURCE:-}"
NODE_MAJOR="${NODE_MAJOR:-22}"
VNM_SKIP_QEMU="${VNM_SKIP_QEMU:-0}"
VNM_SKIP_FW="${VNM_SKIP_FW:-0}"
VNM_SKIP_NODE="${VNM_SKIP_NODE:-0}"
VNM_YES="${VNM_YES:-0}"
VNM_FX="${VNM_FX:-auto}"
VNM_FX_FAST="${VNM_FX_FAST:-0}"
VNM_BRANCH="${VNM_BRANCH:-}"
VNM_REPO_URL="${VNM_REPO_URL:-$REPO_URL_DEFAULT}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd)" || SCRIPT_DIR="$PWD"
WORK_DIR="$(mktemp -d /tmp/vnm-install.XXXXXX)"
LOG_FILE="${VNM_LOG:-/tmp/vnm-installer-$(date +%Y%m%d-%H%M%S).log}"
: > "$LOG_FILE" 2>/dev/null || LOG_FILE="/dev/null"

# ─────────────────────────────────────────────────────────────────────────────
# 1. FX ENGINE — truecolor gradients, banner, spinner, bars, menu
#    Levels: 3 = truecolor + animation · 2 = 256-color, static ·
#            1 = basic ANSI · 0 = plain (pipes, NO_COLOR, dumb terms)
# ─────────────────────────────────────────────────────────────────────────────
FX_LEVEL=0
detect_fx_level() {
  local lvl=1
  if [ -t 1 ]; then
    lvl=2
    case "${COLORTERM:-}" in
      truecolor|24bit) lvl=3 ;;
    esac
    case "${TERM:-}" in
      *-truecolor|alacritty|kitty|wezterm|foot) lvl=3 ;;
      *-256color) [ "$lvl" -lt 2 ] && lvl=2 ;;
      dumb) lvl=1 ;;
    esac
  fi
  case "$VNM_FX" in
    high|3) lvl=3 ;;
    low|2)  [ "$lvl" -gt 2 ] && lvl=2; [ "$lvl" -lt 1 ] && lvl=1 ;;
    off|0|none) lvl=0 ;;
  esac
  # explicit VNM_FX beats NO_COLOR; NO_COLOR only mutes auto detection
  if [ "${VNM_FX:-auto}" = "auto" ] && [ -n "${NO_COLOR:-}" ]; then
    lvl=0
  fi
  FX_LEVEL=$lvl
}
detect_fx_level

# ---- core escapes -----------------------------------------------------------
E_RESET=''; E_BOLD=''; E_DIM=''; E_ITAL=''
E_RED=''; E_GRN=''; E_YLW=''; E_BLU=''; E_MAG=''; E_CYN=''; E_WHT=''
E_BG_RED=''; E_BG_GRN=''; E_INV=''
if [ "$FX_LEVEL" -ge 1 ]; then
  E_RESET=$'\033[0m';  E_BOLD=$'\033[1m';  E_DIM=$'\033[2m'; E_ITAL=$'\033[3m'
  E_RED=$'\033[31m';   E_GRN=$'\033[32m';  E_YLW=$'\033[33m'
  E_BLU=$'\033[34m';   E_MAG=$'\033[35m';  E_CYN=$'\033[36m'; E_WHT=$'\033[97m'
  E_INV=$'\033[7m'
fi
C_HIDE=''; C_SHOW=''
if [ "$FX_LEVEL" -ge 1 ]; then
  C_HIDE=$'\033[?25l'; C_SHOW=$'\033[?25h'
fi

# ---- rgb → escape (level-aware) ---------------------------------------------
fx_rgb() { # r g b  → prefix escape
  if [ "$FX_LEVEL" -ge 3 ]; then
    printf '\033[38;2;%s;%s;%sm' "$1" "$2" "$3"
  elif [ "$FX_LEVEL" -eq 2 ]; then
    # nearest xterm-256 cube color
    local r g b cr cg cb
    r=$1; g=$2; b=$3
    cr=$(( (r * 5 + 127) / 255 )); cg=$(( (g * 5 + 127) / 255 )); cb=$(( (b * 5 + 127) / 255 ))
    printf '\033[38;5;%dm' $(( 16 + cr * 36 + cg * 6 + cb ))
  else
    printf '%s' "$E_CYN"
  fi
}

# ---- gradient text ------------------------------------------------------------
# grad_text "PRESET|text" — presets: aurora sunset mint fire ice candy
GRADIENTS="aurora=34,211,238,167,139,250 sunset=249,115,22,236,72,153 mint=52,211,153,34,211,238 fire=251,191,36,239,68,68 ice=96,165,250,45,212,191 candy=244,114,182,99,102,241"
grad_text() { # $1=preset $2=text [$3=phase 0-1000]
  local preset="$1" text="$2" phase="${3:-0}"
  local spec=""
  case "$GRADIENTS" in *"${preset}="*) spec="${GRADIENTS##*${preset}=}"; spec="${spec%% *}";; esac
  if [ -z "$spec" ]; then printf '%s' "$text"; return; fi
  local r1 g1 b1 r2 g2 b2
  IFS=, read -r r1 g1 b1 r2 g2 b2 <<EOF
$spec
EOF
  local len=${#text} i t r g b
  if [ "$FX_LEVEL" -eq 0 ]; then printf '%s' "$text"; return; fi
  if [ "$len" -lt 2 ]; then
    fx_rgb "$r1" "$g1" "$b1"; printf '%s%s' "$E_BOLD" "$text${E_RESET}"
    return
  fi
  local out=""
  for (( i=0; i<len; i++ )); do
    t=$(( i * 1000 / (len - 1) ))
    t=$(( (t + phase) % 1000 ))
    r=$(( (r1 * (1000 - t) + r2 * t) / 1000 ))
    g=$(( (g1 * (1000 - t) + g2 * t) / 1000 ))
    b=$(( (b1 * (1000 - t) + b2 * t) / 1000 ))
    out+="$(fx_rgb "$r" "$g" "$b")${E_BOLD}${text:i:1}"
  done
  printf '%s%s' "$out" "$E_RESET"
}

# ---- the VNM logo, gradient-painted per column -------------------------------
LOGO_ROWS=(
"██╗   ██╗███╗   ██╗██╗  ██╗██╗   ██╗"
"██║   ██║████╗  ██║██║ ██╔╝██║   ██║"
"██║   ██║██╔██╗ ██║█████╔╝██║   ██║"
"██║   ██║██║╚██╗██║██╔═██╗██║   ██║"
"╚██████╔╝██║ ╚████║██║  ██╗╚██████╔╝"
" ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝"
)
logo_line() { # $1=row text $2=phase
  local row="$1" phase="${2:-0}"
  if [ "$FX_LEVEL" -eq 0 ]; then printf '%s' "$row"; return; fi
  local len=${#row} i t r g b
  local r1=34 g1=211 b1=238 r2=167 g2=139 b2=250
  local out=""
  for (( i=0; i<len; i++ )); do
    t=$(( i * 1000 / (len - 1) )); t=$(( (t + phase) % 1000 ))
    r=$(( (r1 * (1000 - t) + r2 * t) / 1000 ))
    g=$(( (g1 * (1000 - t) + g2 * t) / 1000 ))
    b=$(( (b1 * (1000 - t) + b2 * t) / 1000 ))
    out+="$(fx_rgb "$r" "$g" "$b")${E_BOLD}${row:i:1}"
  done
  printf '%s%s' "$out" "$E_RESET"
}

banner() { # static gradient logo + title
  local pad="$(printf '%*s' 6 '')"
  for row in "${LOGO_ROWS[@]}"; do
    printf '%s%s%s\n' "$pad" "$(logo_line "$row" 0)" ""
  done
  printf '\n'
  printf '%s   %s\n' "$pad" "$(grad_text aurora "⚡ V N M   U N I F I E D   I N S T A L L E R")"
  printf '%s   %s%s%s  %s·%s  %sv%s (rev %s)%s  %s·%s  %sMade by Immortal%s\n' "$pad" \
    "$E_DIM" "Virtualization Management Panel" "$E_RESET" "$E_DIM" "$E_RESET" \
    "$E_BOLD" "$VNM_VERSION" "$VNM_INSTALLER_REV" "$E_RESET" "$E_DIM" "$E_RESET" "$E_MAG" "$E_RESET"
  printf '%s   %s%s%s\n\n' "$pad" "$E_DIM" "$REPO_URL_DEFAULT" "$E_RESET"
}

banner_animated() { # shimmer sweep (fx3 only), then the title block
  if [ "$FX_LEVEL" -lt 3 ] || [ "$VNM_FX_FAST" = "1" ]; then banner; return; fi
  local frames=16 f row pad
  pad="$(printf '%*s' 6 '')"
  printf '%s' "$C_HIDE"
  for row in "${LOGO_ROWS[@]}"; do printf '%s%s\n' "$pad" "$(logo_line "$row" 0)"; done
  for (( f=0; f<frames; f++ )); do
    printf '\033[%dA' "${#LOGO_ROWS[@]}"
    local phase=$(( f * 1000 / frames ))
    for row in "${LOGO_ROWS[@]}"; do
      printf '\033[2K%s%s\n' "$pad" "$(logo_line "$row" "$phase")"
    done
    sleep 0.07
  done
  printf '\033[%dA' "${#LOGO_ROWS[@]}"
  for row in "${LOGO_ROWS[@]}"; do printf '\033[2K%s%s\n' "$pad" "$(logo_line "$row" 0)"; done
  printf '%s' "$C_SHOW"
  printf '\n'
  printf '%s   %s\n' "$pad" "$(grad_text aurora "⚡ V N M   U N I F I E D   I N S T A L L E R")"
  printf '%s   %s%s%s  %s·%s  %sv%s (rev %s)%s  %s·%s  %sMade by Immortal%s\n' "$pad" \
    "$E_DIM" "Virtualization Management Panel" "$E_RESET" "$E_DIM" "$E_RESET" \
    "$E_BOLD" "$VNM_VERSION" "$VNM_INSTALLER_REV" "$E_RESET" "$E_DIM" "$E_RESET" "$E_MAG" "$E_RESET"
  printf '%s   %s%s%s\n\n' "$pad" "$E_DIM" "$REPO_URL_DEFAULT" "$E_RESET"
}

# ---- message primitives -------------------------------------------------------
STEP_TOTAL=0; STEP_NO=0
AGENT_LOG_START_SZ=0
ok()    { printf '   %s%s✔%s  %s\n' "$E_GRN$E_BOLD" '' "$E_RESET" "$1"; }
warn()  { printf '   %s%s⚠%s  %s%s%s\n' "$E_YLW$E_BOLD" '' "$E_RESET" "$E_YLW" "$1" "$E_RESET"; }
err()   { printf '   %s%s✘%s  %s%s%s\n' "$E_RED$E_BOLD" '' "$E_RESET" "$E_RED" "$1" "$E_RESET"; }
info()  { printf '   %s%sℹ%s  %s%s%s\n' "$E_CYN" '' "$E_RESET" "$E_DIM" "$1" "$E_RESET"; }
sub()   { printf '       %s·%s %s\n' "$E_MAG" "$E_RESET" "$1"; }

hdr() { # section header, gradient box
  STEP_NO=$(( STEP_NO + 1 ))
  local title="STEP ${STEP_NO}/${STEP_TOTAL}  ·  ${1}"
  local pad=$(( 58 - ${#title} )); [ "$pad" -lt 1 ] && pad=1
  printf '\n'
  printf '  %s╭──────────────────────────────────────────────────────────╮%s\n' "$(fx_rgb 34 211 238)" "$E_RESET"
  printf '  %s│%s %s%s%*s%s%s│%s\n' "$(fx_rgb 34 211 238)" "$E_RESET" \
    "$(fx_rgb 167 139 250)" "$E_BOLD$title" "$pad" '' "$E_RESET" "$(fx_rgb 167 139 250)" "$E_RESET"
  printf '  %s╰──────────────────────────────────────────────────────────╯%s\n' "$(fx_rgb 167 139 250)" "$E_RESET"
}

line() { printf '  %s%s──────────────────────────────────────────────────────────%s\n' "$E_DIM" '' "$E_RESET"; }

type_out() { # typewriter (fx3 only, else instant)
  local text="$1"
  if [ "$FX_LEVEL" -lt 3 ] || [ "$VNM_FX_FAST" = "1" ]; then printf '%s' "$text"; return; fi
  local i
  for (( i=0; i<${#text}; i++ )); do
    printf '%s' "${text:i:1}"; sleep 0.012
  done
}

# ---- spinner + indeterminate bar around a real command ------------------------
SPIN_FRAMES=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
SPIN_PID=""
spin_stop() {
  [ -n "$SPIN_PID" ] && { kill "$SPIN_PID" 2>/dev/null; wait "$SPIN_PID" 2>/dev/null; SPIN_PID=""; }
  [ "$FX_LEVEL" = "0" ] && return 0
  printf '\033[2K\r'
}
spin_start() { # $1=label
  [ "$FX_LEVEL" -eq 0 ] && { printf '   %s…%s %s\n' "$E_DIM" "$E_RESET" "$1"; return; }
  (
    local f=0 pos=0 dir=1
    while :; do
      local bar="" i
      for (( i=0; i<24; i++ )); do
        if [ "$i" -eq "$pos" ]; then bar+="$(fx_rgb 34 211 238)█"
        elif [ "$i" -eq $(( (pos + 23) % 24 )) ]; then bar+="$(fx_rgb 167 139 250)▓"
        else bar+="░"; fi
      done
      printf '\r   %s%s%s %s %s│%s%s%s│ %s' \
        "$(fx_rgb 34 211 238)" "${SPIN_FRAMES[$(( f % 10 ))]}" "$E_RESET" \
        "$E_BOLD$1$E_RESET" "$E_DIM" "$E_RESET" "$bar" "$E_DIM" "$E_RESET"
      f=$(( f + 1 )); pos=$(( pos + dir ))
      [ "$pos" -le 0 ] && dir=1; [ "$pos" -ge 23 ] && dir=-1
      sleep 0.09
    done
  ) &
  SPIN_PID=$!
}

# run a command with animated feedback; output → log; returns real exit code
fx_run() { # fx_run "label" -- cmd args...
  local label="$1"; shift
  [ "${1:-}" = "--" ] && shift
  printf '%s' "[$(date +%H:%M:%S)] RUN: $*" >> "$LOG_FILE"
  "$@" >> "$LOG_FILE" 2>&1 &
  local cpid=$!
  spin_start "$label"
  local rc=0
  wait "$cpid" || rc=$?
  spin_stop
  if [ "$rc" -eq 0 ]; then ok "$label"
  else
    err "$label ${E_DIM}(exit ${rc})${E_RESET}"
    [ "$LOG_FILE" != "/dev/null" ] && tail -n 6 "$LOG_FILE" 2>/dev/null | sed 's/^/       /' >&2 || true
  fi
  printf '%s\n' " → exit ${rc}" >> "$LOG_FILE"
  return $rc
}

# determinate progress bar (for scripted step sequences)
fx_bar() { # fx_bar cur total label
  local cur="$1" total="$2" label="${3:-}"
  if [ "$FX_LEVEL" -eq 0 ]; then printf '   [%s/%s] %s\n' "$cur" "$total" "$label"; return; fi
  local width=30 filled pct rem i out=""
  pct=$(( total > 0 ? cur * 100 / total : 0 ))
  filled=$(( width * cur / ( total > 0 ? total : 1 ) ))
  for (( i=0; i<width; i++ )); do
    if [ "$i" -lt "$filled" ]; then
      local t=$(( i * 1000 / width ))
      out+="$(fx_rgb $(( (34 * (1000 - t) + 167 * t) / 1000 )) $(( (211 * (1000 - t) + 139 * t) / 1000 )) $(( (238 * (1000 - t) + 250 * t) / 1000 )))█"
    else out+="░"; fi
  done
  printf '\r   %s%s%s %s│%s%s%s %s%d%%%s' \
    "$E_BOLD" "$label" "$E_RESET" "$E_DIM" "$E_RESET" "$out" "$E_DIM" "$E_BOLD" "$pct" "$E_RESET"
  [ "$cur" -ge "$total" ] && printf '\n'
}

# ---- prompt helpers (stdin may be a pipe — read from /dev/tty) ----------------
TTY_DEV=""
detect_tty() {
  if [ -t 0 ]; then TTY_DEV="stdin"; return; fi
  # /dev/tty must not just exist — it must actually open (fails with ENXIO
  # when this process has no controlling terminal, e.g. CI sandboxes)
  if [ -c /dev/tty ] && (exec 3<>/dev/tty) 2>/dev/null; then
    TTY_DEV="/dev/tty"; return
  fi
  TTY_DEV=""
}
detect_tty
ask() { # ask "Question" default → REPLY
  local q="$1" def="${2:-}"
  if [ -n "$TTY_DEV" ]; then
    if [ "$TTY_DEV" = "stdin" ]; then
      printf '%s' "$(grad_text aurora "  ?") ${q} "
      [ -n "$def" ] && printf '%s[%s]%s ' "$E_DIM" "$def" "$E_RESET"
      IFS= read -r REPLY || REPLY=""
    else
      printf '%s' "$(grad_text aurora "  ?") ${q} " > /dev/tty
      [ -n "$def" ] && printf '%s[%s]%s ' "$E_DIM" "$def" "$E_RESET" > /dev/tty
      IFS= read -r REPLY < /dev/tty || REPLY=""
    fi
  else
    REPLY=""
  fi
  [ -z "$REPLY" ] && REPLY="$def"
  printf '%s' "$REPLY" >> "$LOG_FILE"; printf '\n' >> "$LOG_FILE"
}
ask_secret() { # hidden input
  local q="$1"
  if [ -n "$TTY_DEV" ]; then
    printf '%s' "$(grad_text aurora "  ?") ${q} " > /dev/tty 2>/dev/null || printf '%s' "  ? ${q} "
    if command -v stty >/dev/null 2>&1; then
      stty -echo 2>/dev/null || true
      IFS= read -r REPLY < /dev/tty || REPLY=""
      stty echo 2>/dev/null || true
    else
      IFS= read -r REPLY < /dev/tty || REPLY=""
    fi
    printf '\n' > /dev/tty 2>/dev/null || true
  else
    REPLY=""
  fi
}

confirm() { # confirm "Question" default(yes/no) → rc 0 = yes
  local q="$1" def="${2:-yes}"
  # --yes / VNM_YES=1 auto-confirms (scripted uninstalls etc.)
  if [ "$VNM_YES" = "1" ]; then
    printf '   %sℹ%s  %s %s[auto-confirmed via --yes]%s\n' "$E_CYN" "$E_RESET" "$q" "$E_DIM" "$E_RESET"
    return 0
  fi
  if [ -z "$TTY_DEV" ] && [ "$VNM_YES" != "1" ]; then
    warn "no terminal for a confirmation prompt — refusing the destructive default"
    info "re-run with --yes to force, or from a real terminal"
    return 1
  fi
  ask "$q" "$def"
  case "$REPLY" in y|Y|yes|YES|Yes) return 0 ;; n|N|no|NO|No) return 1 ;; esac
  [ "$def" = "yes" ] && return 0 || return 1
}

# ---- animated arrow-key menu ---------------------------------------------------
# menu_select "TITLE" "hint1|hint2|..." → CHOICE (index from 0) — falls back to
# a numbered prompt when there is no usable TTY.
menu_select() {
  local title="$1"; shift
  local -a items=("$@")
  local n=${#items[@]} sel=0 i redraw=1
  if [ -z "$TTY_DEV" ]; then
    # fully non-interactive: pick default (first item) or fail loudly
    if [ "$VNM_YES" = "1" ]; then CHOICE=0; return 0; fi
    printf '%s\n' "$(grad_text aurora "  $title")" >&2
    for i in "${!items[@]}"; do printf '   %d) %s\n' "$(( i + 1 ))" "${items[$i]}" >&2; done
    printf '   %sno terminal — set VNM_ROLE / use flags (see --help)%s\n' "$E_YLW" "$E_RESET" >&2
    return 1
  fi
  local tty_out="/dev/stdout"
  [ "$TTY_DEV" = "/dev/tty" ] && tty_out="/dev/tty"
  printf '%s' "$C_HIDE" > "$tty_out" 2>/dev/null || true
  while :; do
    {
      printf '\n'
      printf '  %s\n' "$(grad_text aurora "  ◆  ${title}")"
      printf '  %s%s%s\n' "$E_DIM" "────────────────────────────────────────────" "$E_RESET"
      for i in "${!items[@]}"; do
        if [ "$i" -eq "$sel" ]; then
          printf '  %s%s ❯ %s%s%s %s\n' "$(fx_rgb 34 211 238)" "$E_BOLD" "${items[$i]}" "$E_RESET" "$(fx_rgb 167 139 250)◀" "$E_RESET"
        else
          printf '  %s   %s %s\n' "$E_DIM" "${items[$i]}" "$E_RESET"
        fi
      done
      printf '  %s%s↑/↓ move · enter select · 1-%d quick%s\n' "$E_DIM" "                    " "$n" "$E_RESET"
    } > "$tty_out"
    local key=""
    IFS= read -rsn1 key < /dev/tty 2>/dev/null || key=""
    case "$key" in
      $'\033')
        local seq=""
        IFS= read -rsn2 -t 0.35 seq < /dev/tty 2>/dev/null || seq=""
        case "$seq" in
          '[A') sel=$(( (sel - 1 + n) % n )) ;;
          '[B') sel=$(( (sel + 1) % n )) ;;
        esac ;;
      '') break ;; # Enter
      $'\n'|$'\r') break ;;
      [1-9]) [ "$key" -le "$n" ] 2>/dev/null && { sel=$(( key - 1 )); break; } ;;
      q|Q) printf '%s' "$C_SHOW" > "$tty_out" 2>/dev/null || true; return 1 ;;
    esac
  done
  printf '%s' "$C_SHOW" > "$tty_out" 2>/dev/null || true
  CHOICE=$sel
  printf '%s\n' "[$(date +%H:%M:%S)] MENU '$title' → ${items[$sel]}" >> "$LOG_FILE"
  return 0
}

# ---- finale -------------------------------------------------------------------
finale() { # finale "TITLE" — big gradient success box (fixed-width, title centered)
  local title="$1"
  local w=46 padL padR
  padL=$(( (w - ${#title}) / 2 )); [ "$padL" -lt 0 ] && padL=0
  padR=$(( w - ${#title} - padL )); [ "$padR" -lt 0 ] && padR=0
  printf '\n'
  printf '  %s\n' "$(grad_text mint "  ╭────────────────────────────────────────────╮")"
  printf '  %s\n' "$(grad_text mint "  │                                              │")"
  printf '  %s%s%s%s%s%s\n' \
    "$(grad_text mint "  │")" "$(printf '%*s' "$padL" '')" \
    "$(grad_text mint "$title")" "$(printf '%*s' "$padR" '')" \
    "$(grad_text mint "│")" ""
  printf '  %s\n' "$(grad_text mint "  │                                              │")"
  printf '  %s\n' "$(grad_text mint "  ╰────────────────────────────────────────────╯")"
}

# ─────────────────────────────────────────────────────────────────────────────
# 2. SYSTEM DETECTION (with animated scan)
# ─────────────────────────────────────────────────────────────────────────────
DET_OS="unknown"; DET_OS_PRETTY="unknown"; DET_PKG=""; DET_ARCH=""
DET_SYSTEMD=0; DET_INIT="none"; DET_INIT_PRETTY=""
DET_NODE_VER=""; DET_QEMU=0; DET_KVM=0; DET_LXC=0; DET_LXD=0
DET_RAM_MB=0; DET_DISK_GB=0

detect_system() {
  local steps=12 i=0
  printf '\n   %s\n' "$(grad_text aurora "◆ SYSTEM SCAN")"
  fx_bar 0 $steps "probing"
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DET_OS="${ID:-unknown}"; DET_OS_PRETTY="${PRETTY_NAME:-$DET_OS}"
  fi
  fx_bar 1 $steps "os"
  DET_ARCH="$(uname -m 2>/dev/null || echo unknown)"
  fx_bar 2 $steps "arch"
  if command -v apt-get >/dev/null 2>&1; then DET_PKG="apt"
  elif command -v dnf >/dev/null 2>&1; then DET_PKG="dnf"
  elif command -v yum >/dev/null 2>&1; then DET_PKG="yum"
  elif command -v zypper >/dev/null 2>&1; then DET_PKG="zypper"
  elif command -v apk >/dev/null 2>&1; then DET_PKG="apk"
  elif command -v pacman >/dev/null 2>&1; then DET_PKG="pacman"
  fi
  fx_bar 3 $steps "pkgmgr"
  # init system: systemd → SysV → OpenRC → none (standalone)
  if command -v systemctl >/dev/null 2>&1 && { [ -d /run/systemd/system ] || [ "$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; }; then
    DET_SYSTEMD=1; DET_INIT="systemd"; DET_INIT_PRETTY="systemd (systemctl)"
  elif command -v rc-update >/dev/null 2>&1 && [ -d /run/openrc ]; then
    DET_INIT="openrc"; DET_INIT_PRETTY="OpenRC (rc-update)"
  elif [ -d /etc/init.d ] && { command -v update-rc.d >/dev/null 2>&1 || command -v chkconfig >/dev/null 2>&1; }; then
    DET_INIT="sysv"; DET_INIT_PRETTY="SysV init (/etc/init.d)"
  else
    DET_INIT="standalone"; DET_INIT_PRETTY="no service manager (standalone)"
  fi
  fx_bar 4 $steps "init"
  if command -v node >/dev/null 2>&1; then DET_NODE_VER="$(node -v 2>/dev/null || echo '')"; fi
  fx_bar 5 $steps "nodejs"
  command -v qemu-system-x86_64 >/dev/null 2>&1 && DET_QEMU=1
  fx_bar 6 $steps "qemu"
  [ -e /dev/kvm ] && DET_KVM=1
  fx_bar 7 $steps "kvm"
  command -v lxc-create >/dev/null 2>&1 && DET_LXC=1
  fx_bar 8 $steps "lxc"
  command -v lxd >/dev/null 2>&1 || command -v lxc >/dev/null 2>&1 && DET_LXD=1
  fx_bar 9 $steps "lxd"
  DET_RAM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  fx_bar 10 $steps "ram"
  DET_DISK_GB="$(df -BG --output=avail / 2>/dev/null | tail -n1 | tr -dc '0-9' || echo 0)"
  fx_bar 11 $steps "disk"
  fx_bar 12 $steps "done"

  printf '\n   %s%s%s\n' "$E_BOLD" "SYSTEM" "$E_RESET"
  printf '   %s┌──────────────────────────────┬──────────────────────────────────┐%s\n' "$E_DIM" "$E_RESET"
  det_row "OS"        "${DET_OS_PRETTY}"
  det_row "Arch"      "${DET_ARCH}"
  det_row "Packages"  "${DET_PKG:-none detected}"
  det_row "Init"      "${DET_INIT_PRETTY}"
  det_row "Node.js"   "${DET_NODE_VER:-not installed (will install)}"
  det_row "QEMU/KVM"  "$( [ "$DET_KVM" = 1 ] && echo 'KVM accel ✓' || { [ "$DET_QEMU" = 1 ] && echo 'QEMU (software)' || echo 'not installed'; } )"
  det_row "LXC/LXD"   "$( [ "$DET_LXC" = 1 ] || [ "$DET_LXD" = 1 ] && echo 'available' || echo 'not installed (optional)' )"
  det_row "Memory"    "${DET_RAM_MB} MB"
  det_row "Disk free" "${DET_DISK_GB} GB"
  printf '   %s└──────────────────────────────┴──────────────────────────────────┘%s\n' "$E_DIM" "$E_RESET"
  printf '\n'
}
det_row() {
  printf '   %s│%s %-28s %s│%s %-32s %s│%s\n' \
    "$E_DIM" "$E_RESET" "$1" "$E_DIM" "$E_RESET" "$2" "$E_DIM" "$E_RESET"
}

# resolve requested mode → what we will actually use (honest, never fake)
# usable: systemd | sysv | openrc | standalone
resolve_mode() { # $1=context label for messages → MODE_EFFECTIVE
  local want="${VNM_MODE:-auto}"
  case "$want" in
    auto)
      case "$DET_INIT" in
        systemd)     MODE_EFFECTIVE="systemd" ;;
        sysv)        MODE_EFFECTIVE="sysv" ;;
        openrc)      MODE_EFFECTIVE="openrc" ;;
        *)           MODE_EFFECTIVE="standalone" ;;
      esac ;;
    systemd)
      if [ "$DET_SYSTEMD" = 1 ]; then MODE_EFFECTIVE="systemd"
      else warn "systemd requested but not available — falling back to a service/standalone mode"; MODE_EFFECTIVE="standalone"; [ "$DET_INIT" = "sysv" ] && MODE_EFFECTIVE="sysv"; [ "$DET_INIT" = "openrc" ] && MODE_EFFECTIVE="openrc"; fi ;;
    service|sysv|initd)
      if [ "$DET_INIT" = "sysv" ]; then MODE_EFFECTIVE="sysv"
      elif [ "$DET_INIT" = "openrc" ]; then MODE_EFFECTIVE="openrc"
      elif [ "$DET_SYSTEMD" = 1 ]; then warn "no SysV init found — using systemd instead"; MODE_EFFECTIVE="systemd"
      else warn "no service manager found — using standalone"; MODE_EFFECTIVE="standalone"; fi ;;
    standalone) MODE_EFFECTIVE="standalone" ;;
    *) err "Unknown VNM_MODE '$want' (use auto|systemd|service|standalone)"; exit 2 ;;
  esac
  [ "$ROOTLESS" = 1 ] && { [ "$MODE_EFFECTIVE" != "standalone" ] && warn "rootless install → standalone mode (no system service)"; MODE_EFFECTIVE="standalone"; }
}

# ─────────────────────────────────────────────────────────────────────────────
# 3. ROOT / ROOTLESS LAYOUT
# ─────────────────────────────────────────────────────────────────────────────
ROOTLESS=0
if [ "$(id -u)" -ne 0 ]; then ROOTLESS=1; fi

ROLE=""

# ─────────────────────────────────────────────────────────────────────────────
# 4. PANEL INSTALL
# ─────────────────────────────────────────────────────────────────────────────
resolve_service_node_bin() { # $1=service_user -> prints node binary executable by that user
  local svc_user="$1"
  local nb; nb="$(command -v node)"
  if [ "$ROOTLESS" = 1 ]; then
    printf '%s' "$nb"; return 0
  fi
  if runuser -u "$svc_user" -- test -x "$nb" 2>/dev/null; then
    printf '%s' "$nb"; return 0
  fi
  local cand
  for cand in /usr/bin/node /usr/local/bin/node; do
    if [ -x "$cand" ] && runuser -u "$svc_user" -- test -x "$cand" 2>/dev/null; then
      local maj; maj="$("$cand" -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
      if [ "$maj" -ge 18 ] 2>/dev/null; then
        printf '%s' "$cand"; return 0
      fi
    fi
  done
  local real_nb; real_nb="$(readlink -f "$nb" 2>/dev/null || printf '%s' "$nb")"
  if cp -f "$real_nb" /usr/local/bin/vnm-node 2>/dev/null && chmod 755 /usr/local/bin/vnm-node 2>/dev/null; then
    printf '%s' "/usr/local/bin/vnm-node"; return 0
  fi
  printf '%s' "$nb"
}

install_panel() {
  STEP_NO=0; STEP_TOTAL=9
  if [ "$ROOTLESS" = 1 ]; then
    INSTALL_DIR="${INSTALL_DIR:-$HOME/.vnm-panel}"
  else
    INSTALL_DIR="${INSTALL_DIR:-/opt/vnm-panel}"
  fi
  local SERVICE_NAME="${SERVICE_NAME:-vnm-panel}"
  local SERVICE_USER
  if [ "$ROOTLESS" = 1 ]; then SERVICE_USER="$(id -un)"; else SERVICE_USER="${SERVICE_USER:-vnm}"; fi
  local PANEL_PORT="${PORT:-8080}"

  hdr "Pre-flight"
  if [ "$ROOTLESS" = 1 ]; then
    warn "Not root — rootless layout: ${E_BOLD}${INSTALL_DIR}${E_RESET} (standalone mode)"
    sub "system install (service user, boot service, firewall) needs: sudo bash vnm-installer.sh"
  else
    ok "Running as root"
  fi
  case "$DET_OS" in
    ubuntu|debian) ok "Supported OS: ${DET_OS_PRETTY}" ;;
    *)
      if [ "${VNM_FORCE_OS:-0}" = "1" ]; then
        warn "Untested OS (${DET_OS_PRETTY}) — continuing (VNM_FORCE_OS=1)"
      else
        err "Unsupported OS: ${DET_OS_PRETTY} (targets Ubuntu/Debian; override with VNM_FORCE_OS=1)"
        exit 1
      fi ;;
  esac

  local UPGRADE=0
  [ -f "${INSTALL_DIR}/app.js" ] && UPGRADE=1
  if [ "$UPGRADE" = 1 ]; then ok "Existing install found — ${E_BOLD}UPGRADE${E_RESET} mode (data & .env kept)"
  else ok "Fresh install → ${INSTALL_DIR}"; fi

  # interactive extras
  if [ -z "${PORT:-}" ] && [ -n "$TTY_DEV" ] && [ "$UPGRADE" = 0 ]; then
    ask "Panel port" "8080"; PANEL_PORT="$REPLY"
  fi

  hdr "System packages (${DET_PKG:-apt})"
  if [ "$ROOTLESS" = 1 ]; then
    info "rootless — skipping system packages (curl/unzip/git needed for remote source)"
  else
    export DEBIAN_FRONTEND=noninteractive
    local -a BASE_PKGS=(curl ca-certificates gnupg unzip git rsync openssl sqlite3)
    if [ "$VNM_SKIP_QEMU" != "1" ] && [ "$DET_PKG" = "apt" ]; then
      BASE_PKGS+=(build-essential python3 libsqlite3-dev qemu-system-x86 qemu-utils ovmf cloud-image-utils genisoimage xorriso bridge-utils net-tools)
    fi
    case "$DET_PKG" in
      apt)
        fx_run "apt-get update" -- apt-get update -y || warn "apt-get update non-zero — continuing"
        fx_run "Install ${#BASE_PKGS[@]} base packages" -- apt-get install -y -qq "${BASE_PKGS[@]}" \
          || { apt-get install -y "${BASE_PKGS[@]}" >> "$LOG_FILE" 2>&1 || { err "base packages failed — see $LOG_FILE"; exit 1; }; }
        ;;
      dnf|yum)
        fx_run "Install base packages (${DET_PKG})" -- "$DET_PKG" install -y "${BASE_PKGS[@]}" || warn "some packages failed — continuing"
        ;;
      *) warn "No supported package manager (${DET_PKG:-none}) — install dependencies manually" ;;
    esac
    [ "$VNM_SKIP_QEMU" = 1 ] && warn "VNM_SKIP_QEMU=1 — QEMU/KVM packages skipped"
  fi

  hdr "Node.js runtime"
  local node_ok=0 major=0
  if command -v node >/dev/null 2>&1; then
    major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
    [ "$major" -ge 18 ] 2>/dev/null && node_ok=1
  fi
  if [ "$node_ok" = 1 ] && [ "$VNM_SKIP_NODE" != "1" ]; then
    ok "Node.js ${DET_NODE_VER} already present — keeping it"
  elif [ "$node_ok" = 1 ]; then
    ok "Using existing Node.js ${DET_NODE_VER} (VNM_SKIP_NODE=1)"
  elif [ "$ROOTLESS" = 1 ]; then
    err "rootless install needs Node.js ≥ 18 already installed (found: ${DET_NODE_VER:-none})"
    info "install it from https://nodejs.org (or: sudo bash vnm-installer.sh), then re-run"
    exit 1
  else
    info "Installing Node.js ${NODE_MAJOR}.x …"
    case "$DET_PKG" in
      apt)
        if curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" -o "$WORK_DIR/nodesource.sh" 2>>"$LOG_FILE"; then
          fx_run "NodeSource setup_${NODE_MAJOR}.x" -- bash "$WORK_DIR/nodesource.sh" || true
          fx_run "apt install nodejs" -- apt-get install -y -qq nodejs || { err "nodejs install failed"; exit 1; }
        else
          warn "NodeSource unreachable — distro Node.js fallback"
          fx_run "apt install nodejs (distro)" -- apt-get install -y -qq nodejs || { err "nodejs install failed"; exit 1; }
        fi ;;
      dnf|yum)
        fx_run "Install nodejs (${DET_PKG})" -- "$DET_PKG" install -y nodejs || { err "nodejs install failed"; exit 1; } ;;
      *) err "No supported package manager to install Node.js — install ≥ 18 manually and re-run"; exit 1 ;;
    esac
    command -v node >/dev/null 2>&1 || { err "Node.js still missing after install"; exit 1; }
    ok "Node.js $(node -v) installed"
  fi

  if [ "$VNM_SKIP_QEMU" != "1" ]; then
    hdr "Hardware virtualization (KVM)"
    if [ "$DET_KVM" = 1 ]; then ok "/dev/kvm usable — VMs get ${E_GRN}hardware acceleration${E_RESET}"
    else warn "/dev/kvm not usable — VMs fall back to software emulation (slower)"
      sub "normal on nested VMs / some VPS plans; check VT-x/AMD-V if unexpected"; fi
  fi

  hdr "Service user & source"
  if [ "$ROOTLESS" = 0 ]; then
    if id -u "$SERVICE_USER" >/dev/null 2>&1; then ok "User ${SERVICE_USER} exists — reusing"
    else fx_run "Create system user ${SERVICE_USER}" -- useradd --system --create-home --shell /usr/sbin/nologin "$SERVICE_USER" || { err "cannot create service user"; exit 1; }; fi
    if getent group kvm >/dev/null 2>&1; then usermod -aG kvm "$SERVICE_USER" 2>/dev/null || true; ok "/dev/kvm access granted (kvm group)"; fi
  fi

  local SRC_DIR=""
  if [ -n "$VNM_SOURCE" ]; then
    if [ -d "$VNM_SOURCE" ]; then SRC_DIR="$VNM_SOURCE"; ok "Local source directory: $SRC_DIR"
    elif [ -f "$VNM_SOURCE" ]; then
      mkdir -p "$WORK_DIR/src"
      case "$VNM_SOURCE" in
        *.zip) fx_run "Unzip source" -- unzip -q "$VNM_SOURCE" -d "$WORK_DIR/src" || { err "unzip failed"; exit 1; } ;;
        *.tar.gz|*.tgz|*.tar.*) fx_run "Untar source" -- tar -xf "$VNM_SOURCE" -C "$WORK_DIR/src" || { err "tar failed"; exit 1; } ;;
        *) err "VNM_SOURCE must be dir/.zip/.tar.gz — got: $VNM_SOURCE"; exit 1 ;;
      esac
      SRC_DIR="$(find "$WORK_DIR/src" -maxdepth 2 -name app.js -printf '%h\n' 2>/dev/null | sort -r | sed -n 1p)"
      [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/app.js" ] || { err "Archive did not contain the panel (app.js missing)"; exit 1; }
      ok "Extracted local archive: ${VNM_SOURCE##*/}"
    else err "VNM_SOURCE path not found: $VNM_SOURCE"; exit 1; fi
  elif [ -f "${SCRIPT_DIR}/app.js" ]; then
    SRC_DIR="$SCRIPT_DIR"; ok "Using source next to installer: $SRC_DIR"
  elif [ -f "${SCRIPT_DIR}/VNM-Panel/app.js" ]; then
    SRC_DIR="${SCRIPT_DIR}/VNM-Panel"; ok "Using bundled source: $SRC_DIR"
  else
    local OWNER_REPO="${VNM_REPO_URL#https://github.com/}"; OWNER_REPO="${OWNER_REPO#http://github.com/}"
    OWNER_REPO="${OWNER_REPO%.git}"; OWNER_REPO="${OWNER_REPO%/}"
    case "$OWNER_REPO" in */*) ;; *) err "Cannot parse owner/repo from VNM_REPO_URL ('$VNM_REPO_URL')"; exit 1 ;; esac
    if command -v git >/dev/null 2>&1; then
      if [ -n "$VNM_BRANCH" ]; then
        fx_run "git clone ${OWNER_REPO} @ ${VNM_BRANCH}" -- git clone --depth 1 --branch "$VNM_BRANCH" "$VNM_REPO_URL" "$WORK_DIR/repo"
      else
        fx_run "git clone ${OWNER_REPO}" -- git clone --depth 1 "$VNM_REPO_URL" "$WORK_DIR/repo"
      fi
      [ -f "$WORK_DIR/repo/app.js" ] && SRC_DIR="$WORK_DIR/repo"
    fi
    if [ -z "$SRC_DIR" ]; then
      local BR
      for BR in ${VNM_BRANCH:-main} master; do
        if curl -fsSL "https://codeload.github.com/${OWNER_REPO}/zip/refs/heads/${BR}" -o "$WORK_DIR/src.zip" 2>>"$LOG_FILE"; then
          mkdir -p "$WORK_DIR/src"
          unzip -q "$WORK_DIR/src.zip" -d "$WORK_DIR/src" 2>>"$LOG_FILE" || { rm -rf "$WORK_DIR/src"; mkdir -p "$WORK_DIR/src"; unzip -q "$WORK_DIR/src.zip" -d "$WORK_DIR/src" 2>>"$LOG_FILE"; }
          SRC_DIR="$(find "$WORK_DIR/src" -maxdepth 2 -name app.js -printf '%h\n' 2>/dev/null | sed -n 1p)"
          [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/app.js" ] && break
          SRC_DIR=""
        fi
      done
      [ -n "$SRC_DIR" ] || { err "Could not download the panel from ${VNM_REPO_URL}"; exit 1; }
      ok "Downloaded ${OWNER_REPO} (${VNM_BRANCH:-main})"
    else ok "Cloned ${OWNER_REPO}"; fi
  fi
  local BUNDLED_MODULES=0
  [ -d "${SRC_DIR}/node_modules" ] && { BUNDLED_MODULES=1; ok "Bundle carries pre-installed node_modules"; }

  hdr "Install files → ${INSTALL_DIR}"
  mkdir -p "${INSTALL_DIR}"
  local STAMP; STAMP="$(date +%Y%m%d-%H%M%S)"
  if [ "$UPGRADE" = 1 ] && [ -d "${INSTALL_DIR}/data" ]; then
    cp -a "${INSTALL_DIR}/data" "${INSTALL_DIR}/data.bak-${STAMP}" 2>/dev/null || true
    sub "previous data backed up → data.bak-${STAMP}"
  fi
  fx_run "rsync panel files" -- rsync -a --delete \
    --exclude node_modules --exclude data --exclude 'data.bak-*' --exclude .env \
    --exclude '*.log' --exclude '*.pid' --exclude 'vnm.db*' \
    "${SRC_DIR}/" "${INSTALL_DIR}/"
  [ $? -ne 0 ] && { err "rsync failed"; exit 1; }
  if [ "$BUNDLED_MODULES" = 1 ]; then
    mkdir -p "${INSTALL_DIR}/node_modules"
    fx_run "rsync bundled node_modules" -- rsync -a "${SRC_DIR}/node_modules/" "${INSTALL_DIR}/node_modules/" || true
  fi
  mkdir -p "${INSTALL_DIR}/data"
  ok "Files in place ($(du -sh "${INSTALL_DIR}" 2>/dev/null | cut -f1))"

  hdr "Dependencies & configuration"
  local deps_healthy=0
  ( cd "${INSTALL_DIR}" && node -e "require('express');require('ejs');require('sqlite3');require('ssh2');require('ws');require('busboy');require('bcryptjs');require('dotenv')" >/dev/null 2>&1 ) && deps_healthy=1
  if [ "$BUNDLED_MODULES" = 1 ] && [ "$deps_healthy" = 1 ]; then
    ok "Bundled dependencies work — skipping npm install"
  elif [ "$BUNDLED_MODULES" = 1 ]; then
    warn "Bundled node_modules don't load here — rebuilding"
    ( cd "${INSTALL_DIR}" && npm rebuild --omit=dev >>"$LOG_FILE" 2>&1 ) || true
    ( cd "${INSTALL_DIR}" && npm install --omit=dev --no-audit --no-fund >>"$LOG_FILE" 2>&1 ) || true
    ( cd "${INSTALL_DIR}" && node -e "require('express');require('sqlite3')" >/dev/null 2>&1 ) || { err "dependency rebuild failed — see $LOG_FILE"; exit 1; }
    ok "Dependencies rebuilt for Node $(node -v)"
  else
    info "npm install --omit=dev (1-3 min first run)…"
    fx_run "npm install (panel dependencies)" -- env npm --prefix "${INSTALL_DIR}" install --omit=dev --no-audit --no-fund \
      || { err "npm install failed — see $LOG_FILE"; exit 1; }
    if ! ( cd "${INSTALL_DIR}" && node -e "require('express');require('sqlite3')" >/dev/null 2>&1 ); then
      warn "Retrying native addon build (sqlite3) with C++17..."
      ( cd "${INSTALL_DIR}" && CXXFLAGS="-std=c++17" npm rebuild sqlite3 --build-from-source >>"$LOG_FILE" 2>&1 ) || true
      ( cd "${INSTALL_DIR}" && node -e "require('express');require('sqlite3')" >/dev/null 2>&1 ) || { err "dependencies fail to load"; exit 1; }
    fi
    ok "Dependencies installed"
  fi

  local ENV_FILE="${INSTALL_DIR}/.env"
  if [ -f "$ENV_FILE" ]; then
    ok "Existing .env kept (edit ${ENV_FILE} to change settings)"
    PANEL_PORT="$(sed -n 's/^PORT=//p' "$ENV_FILE" | tail -n1 | tr -d '[:space:]')"; PANEL_PORT="${PANEL_PORT:-8080}"
  else
    local SESSION_SECRET
    SESSION_SECRET="$(openssl rand -hex 32 2>/dev/null || node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')"
    cat > "$ENV_FILE" <<ENV_EOF
# VNM Panel configuration (generated by vnm-installer on ${STAMP})
PORT=${PANEL_PORT}
VNM_DATA_DIR=${INSTALL_DIR}/data
PANEL_NAME=VNM
PANEL_VERSION=${VNM_VERSION}
DEFAULT_LOGO_URL=/images/logo-new.svg
NODE_ENV=production
# Keep this secret — it signs session cookies.
SESSION_SECRET=${SESSION_SECRET}
# Optional: Discord OAuth (leave empty to disable)
# DISCORD_CLIENT_ID=
# DISCORD_CLIENT_SECRET=
# Optional: SMTP for alerts (leave empty to disable email alerts)
# SMTP_HOST=
# SMTP_PORT=587
# SMTP_USER=
# SMTP_PASS=
ENV_EOF
    chmod 600 "$ENV_FILE"
    ok "Generated .env — random SESSION_SECRET, port ${PANEL_PORT}"
  fi
  if [ "$ROOTLESS" = 0 ]; then
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}" 2>/dev/null || true
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    sub "ownership → ${SERVICE_USER}, .env locked to 600"
  fi

  hdr "Service setup (${MODE_EFFECTIVE})"
  local SERVICE_NODE_BIN; SERVICE_NODE_BIN="$(resolve_service_node_bin "$SERVICE_USER")"
  [ "$SERVICE_NODE_BIN" != "$(command -v node)" ] && sub "service node runtime → ${SERVICE_NODE_BIN}"
  write_panel_ctl "$INSTALL_DIR" "$SERVICE_NAME" "$SERVICE_USER" "$SERVICE_NODE_BIN"

  case "$MODE_EFFECTIVE" in
    systemd)
      stop_standalone_panel "$INSTALL_DIR"
      local SERVICE_FILE="${VNM_UNIT_DIR:-/etc/systemd/system}/${SERVICE_NAME}.service"
      mkdir -p "$(dirname "$SERVICE_FILE")"
      cat > "$SERVICE_FILE" <<UNIT_EOF
[Unit]
Description=VNM Panel - Virtualization Management Panel (Made by Immortal)
Documentation=${REPO_URL_DEFAULT}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
Environment=NODE_ENV=production
ExecStart=${SERVICE_NODE_BIN} ${INSTALL_DIR}/app.js
Restart=on-failure
RestartSec=3
KillMode=mixed
TimeoutStopSec=25
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=${INSTALL_DIR}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_EOF
      systemctl daemon-reload >>"$LOG_FILE" 2>&1
      systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true
      fx_run "systemctl enable --now ${SERVICE_NAME}" -- systemctl restart "${SERVICE_NAME}" \
        || { err "service failed to start — journalctl -u ${SERVICE_NAME} -n 30"; exit 1; }
      ok "systemd unit installed — enabled on boot + started"
      sub "manage: systemctl {status|restart|stop} ${SERVICE_NAME}"
      ;;
    sysv|openrc)
      stop_standalone_panel "$INSTALL_DIR"
      write_panel_initd "$INSTALL_DIR" "$SERVICE_NAME" "$SERVICE_USER" "$SERVICE_NODE_BIN"
      ;;
    standalone)
      # stop a system service if we are migrating modes
      if [ "$ROOTLESS" = 0 ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
      fi
      if [ "$ROOTLESS" = 0 ]; then
        if [ -f "${INSTALL_DIR}/vnm-panel.run" ]; then
          local OLD_PID; OLD_PID="$(cat "${INSTALL_DIR}/vnm-panel.run" 2>/dev/null || true)"
          [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null && kill "$OLD_PID" 2>/dev/null || true
          rm -f "${INSTALL_DIR}/vnm-panel.run"
        fi
        fx_run "start panel (standalone)" -- runuser -u "$SERVICE_USER" -- "${INSTALL_DIR}/vnmctl" start \
          || { err "panel failed to start — ${INSTALL_DIR}/panel.log"; exit 1; }
      else
        fx_run "start panel (standalone)" -- "${INSTALL_DIR}/vnmctl" start \
          || { err "panel failed to start — ${INSTALL_DIR}/panel.log"; exit 1; }
      fi
      ok "Standalone panel started (pidfile + ${E_BOLD}vnmctl${E_RESET} manager)"
      if [ "$ROOTLESS" = 0 ] && command -v crontab >/dev/null 2>&1; then
        local CRON_LINE="@reboot ${INSTALL_DIR}/vnmctl start # vnm-panel-autostart"
        (crontab -u "$SERVICE_USER" -l 2>/dev/null | grep -vF "${INSTALL_DIR}/vnmctl start"; echo "$CRON_LINE") | crontab -u "$SERVICE_USER" - 2>/dev/null \
          && ok "Boot auto-start: @reboot crontab installed" || warn "could not install @reboot crontab (optional)"
      fi
      ;;
  esac
  echo "$MODE_EFFECTIVE" > "${INSTALL_DIR}/.vnm-mode"

  hdr "Firewall & health"
  if [ "$ROOTLESS" = 0 ] && [ "$VNM_SKIP_FW" != "1" ] && command -v ufw >/dev/null 2>&1; then
    fx_run "ufw allow ${PANEL_PORT}/tcp" -- ufw allow "${PANEL_PORT}/tcp" >/dev/null 2>&1 || warn "ufw rule not added (is ufw active?)"
    ok "Firewall: port ${PANEL_PORT}/tcp allowed (ufw)"
  else
    info "Firewall step skipped (no ufw / rootless / VNM_SKIP_FW=1) — open port ${PANEL_PORT} yourself if needed"
  fi

  info "Waiting for the panel to answer on :${PANEL_PORT} …"
  local healthy=0 t
  for t in $(seq 1 30); do
    if curl -fsS -m 3 "http://127.0.0.1:${PANEL_PORT}/api/health" 2>/dev/null | grep -F '"status":"ok"' >/dev/null 2>&1; then healthy=1; break; fi
    sleep 1
  done
  if [ "$healthy" = 1 ]; then ok "Panel is ${E_GRN}UP${E_RESET} — /api/health answered ok"
  else
    warn "Panel did not answer /api/health within 30s — it may still be booting"
    sub "check: ${INSTALL_DIR}/vnmctl logs  (or journalctl -u ${SERVICE_NAME})"
  fi

  PANEL_RESULT_URL="http://$(hostname 2>/dev/null || echo localhost):${PANEL_PORT}"
  PANEL_RESULT_DIR="$INSTALL_DIR"
  PANEL_RESULT_MODE="$MODE_EFFECTIVE"

  finale "✔  V N M   P A N E L   READY"
  printf '     %sURL%s        %s%s\n' "$E_DIM" "$E_RESET" "$E_BOLD" "$PANEL_RESULT_URL"
  printf '     %sInstall%s    %s\n' "$E_DIM" "$E_RESET" "$PANEL_RESULT_DIR"
  printf '     %sMode%s       %s (service manager: %s)\n' "$E_DIM" "$E_RESET" "$PANEL_RESULT_MODE" "$DET_INIT_PRETTY"
  printf '     %sLogin%s      admin / password printed in the service logs%s\n' "$E_DIM" "$E_RESET" "$E_BOLD"
  printf '     %sLogs%s       %s\n' "$E_DIM" "$E_RESET" "journalctl -u ${SERVICE_NAME} -f   ${E_DIM}or${E_RESET}   ${INSTALL_DIR}/vnmctl logs"
  printf '     %sManager%s    %s\n' "$E_DIM" "$E_RESET" "${INSTALL_DIR}/vnmctl {start|stop|restart|status|logs}"
  printf '\n'
  printf '%s\n' "$E_RESET"
}

# ── panel helpers: vnmctl + init.d/OpenRC + standalone stop ──────────────────
write_panel_ctl() { # $1=dir $2=service_name $3=service_user [$4=node_bin]
  local dir="$1" svc="$2" usr="$3" node_bin="${4:-$(command -v node)}"
  cat > "${dir}/vnmctl" <<VNMCTL_EOF
#!/usr/bin/env bash
# vnmctl — VNM Panel manager (Made by Immortal)
#   start | stop | restart | status | logs | upgrade | mode
set -u
DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="${svc}"
RUN_FILE="\$DIR/vnm-panel.run"
LOG_FILE="\$DIR/panel.log"
NODE_BIN="${node_bin}"
MODE_FILE="\$DIR/.vnm-mode"
CHOSEN_MODE="\$( [ -f "\$MODE_FILE" ] && cat "\$MODE_FILE" 2>/dev/null || echo auto )"
case "\$CHOSEN_MODE" in systemd|sysv|openrc|standalone) ;; *) CHOSEN_MODE=auto ;; esac
is_systemd() { command -v systemctl >/dev/null 2>&1 && { [ -d /run/systemd/system ] || [ "\$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; }; }
use_systemd() { [ "\$CHOSEN_MODE" = "systemd" ] && return 0; [ "\$CHOSEN_MODE" = "standalone" ] && return 1; is_systemd; }
use_initd()   { [ "\$CHOSEN_MODE" = "sysv" ] || [ "\$CHOSEN_MODE" = "openrc" ]; }
panel_pid() { [ -f "\$RUN_FILE" ] && cat "\$RUN_FILE" 2>/dev/null || true; }
do_start() {
  local pid; pid="\$(panel_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "Already running (pid \$pid)"; exit 0; fi
  if use_systemd && systemctl is-active --quiet "\$SERVICE_NAME" 2>/dev/null; then echo "Running under systemd (pid \$(systemctl show -p MainPID --value "\$SERVICE_NAME"))"; exit 0; fi
  if use_initd && [ -x "/etc/init.d/\$SERVICE_NAME" ]; then /etc/init.d/\$SERVICE_NAME start; exit \$?; fi
  ( cd "\$DIR" && set -a && . "\$DIR/.env" 2>/dev/null; set +a; nohup "\$NODE_BIN" app.js >> "\$LOG_FILE" 2>&1 & echo \$! > "\$RUN_FILE" )
  sleep 1
  local newpid; newpid="\$(panel_pid)"
  if [ -n "\$newpid" ] && kill -0 "\$newpid" 2>/dev/null; then
    echo "Started VNM Panel (pid \$newpid)  →  logs: \$LOG_FILE"
  else
    echo "FAILED to start — last log lines:"; tail -n 15 "\$LOG_FILE" 2>/dev/null; exit 1
  fi
}
do_stop() {
  local pid; pid="\$(panel_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill "\$pid" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "\$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "\$pid" 2>/dev/null || true
    rm -f "\$RUN_FILE"; echo "Stopped."
  elif use_systemd && systemctl is-active --quiet "\$SERVICE_NAME" 2>/dev/null; then
    systemctl stop "\$SERVICE_NAME"; echo "Stopped (systemd)."
  elif use_initd && [ -x "/etc/init.d/\$SERVICE_NAME" ]; then
    /etc/init.d/\$SERVICE_NAME stop
  else
    echo "Not running."
  fi
}
case "\${1:-help}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; sleep 1; do_start ;;
  status)
    if use_systemd && systemctl is-active --quiet "\$SERVICE_NAME" 2>/dev/null; then
      echo "mode: systemd   status: ACTIVE   pid: \$(systemctl show -p MainPID --value "\$SERVICE_NAME")"
    elif use_initd && [ -x "/etc/init.d/\$SERVICE_NAME" ] && [ -f "/run/\$SERVICE_NAME.pid" ]; then
      echo "mode: \$CHOSEN_MODE   status: see /etc/init.d/\$SERVICE_NAME status"
    else
      pid="\$(panel_pid)"
      if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "mode: standalone   status: ACTIVE   pid: \$pid"
      else echo "mode: \$CHOSEN_MODE   status: STOPPED"; exit 1; fi
    fi ;;
  logs)
    if use_systemd && systemctl is-active --quiet "\$SERVICE_NAME" 2>/dev/null; then journalctl -u "\$SERVICE_NAME" -f
    elif use_initd && [ -x "/etc/init.d/\$SERVICE_NAME" ]; then tail -f "\$LOG_FILE"
    else tail -f "\$LOG_FILE"; fi ;;
  upgrade)
    echo "Upgrading via vnm-installer (data & .env are kept)…"
    if command -v curl >/dev/null; then
      curl -fsSL "${REPO_URL_DEFAULT}/raw/main/vnm-installer.sh" | VNM_ROLE=panel INSTALL_DIR="\$DIR" bash
    else echo "curl not available — download vnm-installer.sh and re-run"; exit 1; fi ;;
  mode) echo "\$CHOSEN_MODE" ;;
  *) cat <<'USAGE'
vnmctl — VNM Panel manager (Made by Immortal)
  vnmctl start | stop | restart | status | logs | upgrade | mode
USAGE
  ;;
esac
VNMCTL_EOF
  chmod +x "${dir}/vnmctl"
  ok "Installed ${dir}/vnmctl manager"
}

stop_standalone_panel() { # $1=dir
  local dir="$1"
  if [ -f "${dir}/vnm-panel.run" ]; then
    local OLD_PID; OLD_PID="$(cat "${dir}/vnm-panel.run" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then kill "$OLD_PID" 2>/dev/null || true; sleep 1; fi
    rm -f "${dir}/vnm-panel.run"
  fi
}

write_panel_initd() { # $1=dir $2=svc $3=user [$4=node_bin] → SysV or OpenRC service
  local dir="$1" svc="$2" usr="$3" node_bin="${4:-$(command -v node)}"
  local INITD="/etc/init.d/${svc}"
  if [ "$MODE_EFFECTIVE" = "openrc" ]; then
    cat > "$INITD" <<OPENRC_EOF
#!/sbin/openrc-run
name="${svc}"
description="VNM Panel - Virtualization Management Panel (Made by Immortal)"
command="${node_bin}"
command_args="${dir}/app.js"
command_background="yes"
directory="${dir}"
output_log="${dir}/panel.log"
error_log="${dir}/panel.log"
pidfile="/run/${svc}.pid"
export VNM_DATA_DIR="${dir}/data"
export NODE_ENV=production
depend() { need net; }
OPENRC_EOF
    chmod +x "$INITD"
    fx_run "rc-update add ${svc} default" -- rc-update add "$svc" default || warn "rc-update failed — start manually: /etc/init.d/${svc} start"
    fx_run "start ${svc} (OpenRC)" -- "$INITD" start || { err "service failed to start"; exit 1; }
    ok "OpenRC service installed + started (${svc})"
  else
    cat > "$INITD" <<INITD_EOF
#!/bin/bash
### BEGIN INIT INFO
# Provides:          ${svc}
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: VNM Panel - Virtualization Management Panel
# Description:       VNM Panel web control plane (Made by Immortal)
### END INIT INFO
DIR="${dir}"
RUN_FILE="\$DIR/vnm-panel.run"
LOG_FILE="\$DIR/panel.log"
NODE_BIN="${node_bin}"
SVC_USER="${usr}"
[ -f /etc/rc.status ] && . /etc/rc.status 2>/dev/null || true
panel_pid() { [ -f "\$RUN_FILE" ] && cat "\$RUN_FILE" 2>/dev/null || true; }
do_start() {
  local pid; pid="\$(panel_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] already running (pid \$pid)"; return 0; fi
  if command -v start-stop-daemon >/dev/null 2>&1; then
    start-stop-daemon --start --background --make-pidfile --pidfile "\$RUN_FILE" \\
      --chuid "\$SVC_USER" --chdir "\$DIR" --startas /bin/sh -- -c "set -a; [ -f '\$DIR/.env' ] && . '\$DIR/.env'; set +a; export NODE_ENV=production; exec '\$NODE_BIN' '\$DIR/app.js' >> '\$LOG_FILE' 2>&1"
  else
    ( cd "\$DIR" && set -a && . "\$DIR/.env" 2>/dev/null; set +a; nohup "\$NODE_BIN" app.js >> "\$LOG_FILE" 2>&1 & echo \$! > "\$RUN_FILE" )
  fi
  sleep 1
  pid="\$(panel_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] started (pid \$pid)"; return 0
  else echo "[!!] failed — tail of \$LOG_FILE:"; tail -n 10 "\$LOG_FILE" 2>/dev/null; return 1; fi
}
do_stop() {
  local pid; pid="\$(panel_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill "\$pid" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "\$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "\$pid" 2>/dev/null || true; rm -f "\$RUN_FILE"; echo "[ok] stopped"
  else echo "[ok] not running"; fi
}
case "\${1:-}" in
  start) do_start ;;
  stop)  do_stop ;;
  restart) do_stop; sleep 1; do_start ;;
  status)
    pid="\$(panel_pid)"
    if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] running (pid \$pid)"; exit 0
    else echo "[!!] stopped"; exit 3; fi ;;
  *) echo "Usage: \$0 {start|stop|restart|status}"; exit 2 ;;
esac
INITD_EOF
    chmod +x "$INITD"
    if command -v update-rc.d >/dev/null 2>&1; then
      fx_run "update-rc.d ${svc} defaults" -- update-rc.d "$svc" defaults || warn "update-rc.d failed"
    elif command -v chkconfig >/dev/null 2>&1; then
      fx_run "chkconfig --add ${svc}" -- chkconfig --add "$svc" || warn "chkconfig failed"
    fi
    fx_run "start ${svc} (SysV)" -- "$INITD" start || { err "service failed to start"; exit 1; }
    ok "SysV init service installed + started (/etc/init.d/${svc})"
    sub "manage: /etc/init.d/${svc} {start|stop|restart|status}"
  fi
}

# ─────────────────────────────────────────────────────────────────────────────
# 5. NODE AGENT INSTALL
# ─────────────────────────────────────────────────────────────────────────────
install_agent() { # $1=panel_url $2=token  (empty = ask)
  local panel_url="${1:-${VNM_PANEL_URL:-}}"
  local token="${2:-${VNM_TOKEN:-}}"

  if [ -z "$panel_url" ] || [ -z "$token" ]; then
    if [ -z "$TTY_DEV" ]; then
      err "no terminal available for prompts — pass them instead:"
      printf '     %sVNM_PANEL_URL=https://panel.example.com VNM_TOKEN=vnm_agent_… bash vnm-installer.sh --role node%s\n' "$E_BOLD" "$E_RESET" >&2
      exit 2
    fi
    hdr "Node Agent — panel connection"
    if [ -z "$panel_url" ]; then
      while :; do
        ask "Panel URL (e.g. https://panel.example.com)" ""
        panel_url="${REPLY%%/}"
        case "$panel_url" in
          http://*|https://*) break ;;
          *) warn "URL must start with http:// or https://" ;;
        esac
      done
    fi
    if [ -z "$token" ]; then
      ask_secret "Agent token (vnm_agent_… — from the panel's Nodes page)"
      token="$REPLY"
      case "$token" in
        vnm_agent_*) ;;
        *) warn "token doesn't look like vnm_agent_… — the agent may fail to connect" ;;
      esac
    fi
  fi
  VNM_PANEL_URL="$panel_url"; VNM_TOKEN="$token"

  STEP_NO=0; STEP_TOTAL=6
  hdr "Node Agent — pre-flight"
  local AGENT_SRC=""
  if [ -f "${SCRIPT_DIR}/agent.js" ] && [ -f "${SCRIPT_DIR}/package.json" ] && grep -q '"vnm-node-agent"' "${SCRIPT_DIR}/package.json" 2>/dev/null; then
    AGENT_SRC="$SCRIPT_DIR"
  elif [ -f "${SCRIPT_DIR}/node-agent/agent.js" ]; then
    AGENT_SRC="${SCRIPT_DIR}/node-agent"
  elif [ -n "$VNM_SOURCE" ] && [ -d "$VNM_SOURCE" ] && [ -f "${VNM_SOURCE}/node-agent/agent.js" ]; then
    AGENT_SRC="${VNM_SOURCE}/node-agent"
  elif [ -f "${SCRIPT_DIR}/app.js" ] || [ -f "${VNM_SOURCE:-/nonexistent}/app.js" ]; then
    # panel tree around us → agent lives in node-agent/
    local base="${VNM_SOURCE:-$SCRIPT_DIR}"
    [ -f "${base}/node-agent/agent.js" ] && AGENT_SRC="${base}/node-agent"
  fi
  if [ -z "$AGENT_SRC" ]; then
    # fetch the agent package straight from the panel (its own /api/nodes/agent-package route)
    info "Fetching agent package from the panel…"
    if curl -fsSL -m 60 -H "Authorization: Bearer ${token}" "${panel_url}/api/nodes/agent-package" -o "$WORK_DIR/vnm-agent.tar.gz" 2>>"$LOG_FILE"; then
      mkdir -p "$WORK_DIR/agent-pkg" && tar xzf "$WORK_DIR/vnm-agent.tar.gz" -C "$WORK_DIR/agent-pkg" 2>>"$LOG_FILE"
      AGENT_SRC="$(find "$WORK_DIR/agent-pkg" -maxdepth 2 -name agent.js -printf '%h\n' 2>/dev/null | sed -n 1p)"
    fi
  fi
  if [ -z "$AGENT_SRC" ] || [ ! -f "${AGENT_SRC}/agent.js" ]; then
    err "Could not locate the node-agent sources (no local tree, panel package download failed)"
    sub "run from the repo, or set VNM_SOURCE=<panel source dir>"
    exit 1
  fi
  ok "Agent source: ${AGENT_SRC}"

  # reachability (honest, non-fatal — agent retries anyway)
  if curl -fsS -m 8 -o /dev/null -w '' "${panel_url}/api/health" 2>>"$LOG_FILE"; then
    ok "Panel answered on ${panel_url}"
  else
    warn "Panel did not answer on ${panel_url} yet — the agent will keep retrying in the background"
  fi

  hdr "Node.js runtime"
  local node_ok=0 major=0
  if command -v node >/dev/null 2>&1; then
    major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
    [ "$major" -ge 18 ] 2>/dev/null && node_ok=1
  fi
  if [ "$node_ok" = 1 ]; then ok "Node.js $(node -v) present"
  elif [ "$ROOTLESS" = 1 ]; then
    err "rootless agent needs Node.js ≥ 18 already installed (found ${DET_NODE_VER:-none})"; exit 1
  else
    case "$DET_PKG" in
      apt)
        if curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" -o "$WORK_DIR/nodesource.sh" 2>>"$LOG_FILE"; then
          fx_run "NodeSource setup_${NODE_MAJOR}.x" -- bash "$WORK_DIR/nodesource.sh" || true
        fi
        fx_run "apt install nodejs" -- apt-get install -y -qq nodejs || { err "nodejs install failed"; exit 1; } ;;
      dnf|yum) fx_run "Install nodejs (${DET_PKG})" -- "$DET_PKG" install -y nodejs || { err "nodejs install failed"; exit 1; } ;;
      *) err "install Node.js ≥ 18 manually and re-run"; exit 1 ;;
    esac
    command -v node >/dev/null 2>&1 || { err "Node.js still missing"; exit 1; }
    ok "Node.js $(node -v) installed"
  fi

  hdr "Install agent files"
  local AGENT_DIR AGENT_CONF_DIR
  if [ "$ROOTLESS" = 1 ]; then
    AGENT_DIR="$HOME/.vnm-agent"; AGENT_CONF_DIR="$HOME/.config/vnm-agent"
  else
    AGENT_DIR="/opt/vnm-agent"; AGENT_CONF_DIR="/etc/vnm-agent"
  fi
  mkdir -p "$AGENT_DIR" "$AGENT_CONF_DIR"
  # keep the run/pid file so a running agent stays managable across upgrades
  fx_run "rsync agent files" -- rsync -a --delete --exclude node_modules --exclude '.vnm-mode' --exclude '*.log' --exclude '*.pid' --exclude 'vnm-agent.run' "${AGENT_SRC}/" "$AGENT_DIR/"
  [ -d "${AGENT_SRC}/node_modules" ] && rsync -a "${AGENT_SRC}/node_modules/" "${AGENT_DIR}/node_modules/" 2>>"$LOG_FILE" || true
  if [ -f "${AGENT_DIR}/package.json" ] && [ ! -d "${AGENT_DIR}/node_modules" ]; then
    fx_run "npm install (agent)" -- env npm --prefix "$AGENT_DIR" install --omit=dev --no-audit --no-fund \
      || { err "agent npm install failed — see $LOG_FILE"; exit 1; }
  fi
  ( cd "$AGENT_DIR" && node -e "require('ws')" >/dev/null 2>&1 ) || { err "agent dependencies don't load"; exit 1; }
  ok "Agent installed → ${AGENT_DIR}"

  if [ "$ROOTLESS" = 0 ]; then
    if id -u vnm-agent >/dev/null 2>&1; then ok "User vnm-agent exists — reusing"
    else fx_run "Create system user vnm-agent" -- useradd --system --create-home --shell /usr/sbin/nologin vnm-agent || { err "cannot create vnm-agent user"; exit 1; }; fi
  fi

  hdr "Agent configuration"
  cat > "${AGENT_CONF_DIR}/config.json" <<AGENT_CONF_EOF
{
  "panelUrl": "${panel_url}",
  "token": "${token}",
  "vmDir": "${AGENT_DIR}/vms"
}
AGENT_CONF_EOF
  chmod 600 "${AGENT_CONF_DIR}/config.json"
  # agent.env is what the service/ctl actually exports at start (proven pattern)
  cat > "${AGENT_CONF_DIR}/agent.env" <<AGENT_ENV_EOF
PANEL_URL=${panel_url}
AGENT_TOKEN=${token}
AGENT_CONFIG=${AGENT_CONF_DIR}/config.json
AGENT_VM_DIR=${AGENT_DIR}/vms
AGENT_ENV_EOF
  chmod 600 "${AGENT_CONF_DIR}/agent.env"
  if [ "$ROOTLESS" = 0 ]; then
    chown -R vnm-agent:vnm-agent "$AGENT_DIR" "$AGENT_CONF_DIR" 2>/dev/null || true
  fi
  mkdir -p "${AGENT_DIR}/vms"
  ok "Config written (600): ${AGENT_CONF_DIR}/agent.env → ${panel_url}"

  hdr "Service setup (${MODE_EFFECTIVE})"
  local AGENT_SVC_USER; [ "$ROOTLESS" = 1 ] && AGENT_SVC_USER="$(id -un)" || AGENT_SVC_USER="vnm-agent"
  local AGENT_NODE_BIN; AGENT_NODE_BIN="$(resolve_service_node_bin "$AGENT_SVC_USER")"
  [ "$AGENT_NODE_BIN" != "$(command -v node)" ] && sub "agent node runtime → ${AGENT_NODE_BIN}"
  write_agent_ctl "$AGENT_DIR" "${AGENT_CONF_DIR}/agent.env" "$AGENT_NODE_BIN"
  case "$MODE_EFFECTIVE" in
    systemd)
      cat > "/etc/systemd/system/vnm-agent.service" <<AGENT_UNIT_EOF
[Unit]
Description=VNM Node Agent - worker node daemon (Made by Immortal)
Documentation=${REPO_URL_DEFAULT}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${AGENT_SVC_USER}
Group=${AGENT_SVC_USER}
WorkingDirectory=${AGENT_DIR}
EnvironmentFile=${AGENT_CONF_DIR}/agent.env
ExecStart=${AGENT_NODE_BIN} ${AGENT_DIR}/agent.js
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=20
NoNewPrivileges=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
AGENT_UNIT_EOF
      systemctl daemon-reload >>"$LOG_FILE" 2>&1
      systemctl enable vnm-agent >/dev/null 2>&1 || true
      fx_run "systemctl enable --now vnm-agent" -- systemctl restart vnm-agent \
        || { err "vnm-agent failed to start — journalctl -u vnm-agent -n 30"; exit 1; }
      ok "systemd unit vnm-agent installed — enabled + started"
      ;;
    sysv|openrc)
      write_agent_initd "$AGENT_DIR" "${AGENT_CONF_DIR}/agent.env" "$AGENT_SVC_USER" "$AGENT_NODE_BIN"
      ;;
    standalone)
      # ALWAYS restart a running agent so the NEW config takes effect
      local LOG_START_SZ=0
      [ -f "${AGENT_DIR}/agent.log" ] && LOG_START_SZ=$(stat -c '%s' "${AGENT_DIR}/agent.log" 2>/dev/null || echo 0)
      if [ "$ROOTLESS" = 1 ]; then
        "${AGENT_DIR}/vnmagentctl" stop >/dev/null 2>&1 || true
        fx_run "start agent (standalone)" -- "${AGENT_DIR}/vnmagentctl" start || { err "agent failed to start"; exit 1; }
      else
        runuser -u "$AGENT_SVC_USER" -- "${AGENT_DIR}/vnmagentctl" stop >/dev/null 2>&1 || true
        fx_run "start agent (standalone)" -- runuser -u "$AGENT_SVC_USER" -- "${AGENT_DIR}/vnmagentctl" start || { err "agent failed to start"; exit 1; }
      fi
      ok "Standalone agent started (pidfile + vnmagentctl)"
      if [ "$ROOTLESS" = 0 ] && command -v crontab >/dev/null 2>&1; then
        local CRON_LINE="@reboot ${AGENT_DIR}/vnmagentctl start # vnm-agent-autostart"
        (crontab -u "$AGENT_SVC_USER" -l 2>/dev/null | grep -vF "${AGENT_DIR}/vnmagentctl start"; echo "$CRON_LINE") | crontab -u "$AGENT_SVC_USER" - 2>/dev/null \
          && ok "Boot auto-start: @reboot crontab installed" || warn "could not install @reboot crontab (optional)"
      fi
      AGENT_LOG_START_SZ="$LOG_START_SZ"
      ;;
  esac
  echo "$MODE_EFFECTIVE" > "${AGENT_DIR}/.vnm-mode"

  hdr "Connectivity check"
  sleep 2
  local agent_log="${AGENT_DIR}/agent.log"
  local log_delta=""
  if [ -f "$agent_log" ]; then
    log_delta="$(tail -c +$(( ${AGENT_LOG_START_SZ:-0} + 1 )) "$agent_log" 2>/dev/null || true)"
  fi
  if [ -n "$log_delta" ] && printf '%s' "$log_delta" | grep -F "Connected to panel" >/dev/null 2>&1; then
    ok "Agent ${E_GRN}CONNECTED${E_RESET} to the panel (log confirms)"
  elif [ "$MODE_EFFECTIVE" = "systemd" ] && journalctl -u vnm-agent -n 40 --no-pager 2>/dev/null | grep -F "Connected to panel" >/dev/null 2>&1; then
    ok "Agent ${E_GRN}CONNECTED${E_RESET} to the panel (journal confirms)"
  else
    warn "No 'Connected to panel' line yet — the agent retries automatically"
    sub "check later: ${AGENT_DIR}/vnmagentctl logs  (or journalctl -u vnm-agent -f)"
  fi

  AGENT_RESULT_DIR="$AGENT_DIR"
  finale "✔  N O D E   A G E N T   READY"
  printf '     %sPanel%s      %s\n' "$E_DIM" "$E_RESET" "$panel_url"
  printf '     %sInstall%s    %s\n' "$E_DIM" "$E_RESET" "$AGENT_DIR"
  printf '     %sMode%s       %s (service manager: %s)\n' "$E_DIM" "$E_RESET" "$MODE_EFFECTIVE" "$DET_INIT_PRETTY"
  printf '     %sManager%s    %s\n' "$E_DIM" "$E_RESET" "${AGENT_DIR}/vnmagentctl {start|stop|restart|status|logs}"
  printf '     %sNext%s       approve/see the node on the panel → Admin → Nodes\n' "$E_DIM" "$E_RESET"
  printf '\n%s\n' "$E_RESET"
}

# ── agent helpers ─────────────────────────────────────────────────────────────
write_agent_ctl() { # $1=agent_dir $2=agent.env path [$3=node_bin]
  local dir="$1" conf="$2" node_bin="${3:-$(command -v node)}"
  cat > "${dir}/vnmagentctl" <<AGENTCTL_EOF
#!/usr/bin/env bash
# vnmagentctl — VNM Node Agent manager (Made by Immortal)
#   start | stop | restart | status | logs | mode
set -u
DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
CONF_ENV="${conf}"
RUN_FILE="\$DIR/vnm-agent.run"
LOG_FILE="\$DIR/agent.log"
NODE_BIN="${node_bin}"
MODE_FILE="\$DIR/.vnm-mode"
CHOSEN_MODE="\$( [ -f "\$MODE_FILE" ] && cat "\$MODE_FILE" 2>/dev/null || echo auto )"
case "\$CHOSEN_MODE" in systemd|sysv|openrc|standalone) ;; *) CHOSEN_MODE=auto ;; esac
is_systemd() { command -v systemctl >/dev/null 2>&1 && { [ -d /run/systemd/system ] || [ "\$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; }; }
use_systemd() { [ "\$CHOSEN_MODE" = "systemd" ] && return 0; [ "\$CHOSEN_MODE" = "standalone" ] && return 1; is_systemd; }
agent_pid() { [ -f "\$RUN_FILE" ] && cat "\$RUN_FILE" 2>/dev/null || true; }
do_start() {
  local pid; pid="\$(agent_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "Already running (pid \$pid)"; exit 0; fi
  if use_systemd && systemctl is-active --quiet vnm-agent 2>/dev/null; then echo "Running under systemd (pid \$(systemctl show -p MainPID --value vnm-agent))"; exit 0; fi
  if [ "\$CHOSEN_MODE" = "sysv" ] || [ "\$CHOSEN_MODE" = "openrc" ]; then [ -x /etc/init.d/vnm-agent ] && { /etc/init.d/vnm-agent start; exit \$?; }; fi
  ( cd "\$DIR" && set -a && . "\$CONF_ENV" 2>/dev/null; set +a; nohup "\$NODE_BIN" agent.js >> "\$LOG_FILE" 2>&1 & echo \$! > "\$RUN_FILE" )
  sleep 1
  local newpid; newpid="\$(agent_pid)"
  if [ -n "\$newpid" ] && kill -0 "\$newpid" 2>/dev/null; then echo "Started VNM Node Agent (pid \$newpid) → logs: \$LOG_FILE"
  else echo "FAILED — tail:"; tail -n 15 "\$LOG_FILE" 2>/dev/null; exit 1; fi
}
do_stop() {
  local pid; pid="\$(agent_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill "\$pid" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "\$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "\$pid" 2>/dev/null || true; rm -f "\$RUN_FILE"; echo "Stopped."
  elif use_systemd && systemctl is-active --quiet vnm-agent 2>/dev/null; then systemctl stop vnm-agent; echo "Stopped (systemd)."
  elif [ -x /etc/init.d/vnm-agent ]; then /etc/init.d/vnm-agent stop
  else echo "Not running."; fi
}
case "\${1:-help}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; sleep 1; do_start ;;
  status)
    pid="\$(agent_pid)"
    if use_systemd && systemctl is-active --quiet vnm-agent 2>/dev/null; then echo "mode: systemd   status: ACTIVE   pid: \$(systemctl show -p MainPID --value vnm-agent)"
    elif [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "mode: standalone   status: ACTIVE   pid: \$pid"
    else echo "mode: \$CHOSEN_MODE   status: STOPPED"; exit 1; fi ;;
  logs) if use_systemd && systemctl is-active --quiet vnm-agent 2>/dev/null; then journalctl -u vnm-agent -f; else tail -f "\$LOG_FILE"; fi ;;
  mode) echo "\$CHOSEN_MODE" ;;
  *) echo "vnmagentctl — start | stop | restart | status | logs | mode" ;;
esac
AGENTCTL_EOF
  chmod +x "${dir}/vnmagentctl"
  ok "Installed ${dir}/vnmagentctl manager"
}

write_agent_initd() { # $1=dir $2=agent.env $3=user [$4=node_bin]
  local dir="$1" conf="$2" usr="$3" node_bin="${4:-$(command -v node)}"
  local INITD="/etc/init.d/vnm-agent"
  if [ "$MODE_EFFECTIVE" = "openrc" ]; then
    cat > "$INITD" <<OPENRC_EOF
#!/sbin/openrc-run
name="vnm-agent"
description="VNM Node Agent - worker node daemon (Made by Immortal)"
command="${node_bin}"
command_args="${dir}/agent.js"
command_background="yes"
directory="${dir}"
output_log="${dir}/agent.log"
error_log="${dir}/agent.log"
pidfile="/run/vnm-agent.pid"
environment_file="${conf}"
depend() { need net; }
OPENRC_EOF
    chmod +x "$INITD"
    fx_run "rc-update add vnm-agent default" -- rc-update add vnm-agent default || warn "rc-update failed"
    fx_run "start vnm-agent (OpenRC)" -- "$INITD" start || { err "vnm-agent failed to start"; exit 1; }
    ok "OpenRC service vnm-agent installed + started"
  else
    cat > "$INITD" <<INITD_EOF
#!/bin/bash
### BEGIN INIT INFO
# Provides:          vnm-agent
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: VNM Node Agent worker daemon
### END INIT INFO
DIR="${dir}"
CONF_ENV="${conf}"
RUN_FILE="\$DIR/vnm-agent.run"
LOG_FILE="\$DIR/agent.log"
NODE_BIN="${node_bin}"
SVC_USER="${usr}"
[ -f "\$CONF_ENV" ] && { set -a; . "\$CONF_ENV"; set +a; }
agent_pid() { [ -f "\$RUN_FILE" ] && cat "\$RUN_FILE" 2>/dev/null || true; }
do_start() {
  local pid; pid="\$(agent_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] already running (pid \$pid)"; return 0; fi
  if command -v start-stop-daemon >/dev/null 2>&1; then
    start-stop-daemon --start --background --make-pidfile --pidfile "\$RUN_FILE" \\
      --chuid "\$SVC_USER" --chdir "\$DIR" --startas /bin/sh -- -c "set -a; [ -f '\$CONF_ENV' ] && . '\$CONF_ENV'; set +a; exec '\$NODE_BIN' '\$DIR/agent.js' >> '\$LOG_FILE' 2>&1"
  else
    ( cd "\$DIR" && set -a && . "\$CONF_ENV" 2>/dev/null; set +a; nohup "\$NODE_BIN" agent.js >> "\$LOG_FILE" 2>&1 & echo \$! > "\$RUN_FILE" )
  fi
  sleep 1
  pid="\$(agent_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] started (pid \$pid)"; return 0
  else echo "[!!] failed — tail of \$LOG_FILE:"; tail -n 10 "\$LOG_FILE" 2>/dev/null; return 1; fi
}
do_stop() {
  local pid; pid="\$(agent_pid)"
  if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill "\$pid" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "\$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "\$pid" 2>/dev/null || true; rm -f "\$RUN_FILE"; echo "[ok] stopped"
  else echo "[ok] not running"; fi
}
case "\${1:-}" in
  start) do_start ;;
  stop)  do_stop ;;
  restart) do_stop; sleep 1; do_start ;;
  status)
    pid="\$(agent_pid)"
    if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then echo "[ok] running (pid \$pid)"; exit 0
    else echo "[!!] stopped"; exit 3; fi ;;
  *) echo "Usage: \$0 {start|stop|restart|status}"; exit 2 ;;
esac
INITD_EOF
    chmod +x "$INITD"
    if command -v update-rc.d >/dev/null 2>&1; then
      fx_run "update-rc.d vnm-agent defaults" -- update-rc.d vnm-agent defaults || warn "update-rc.d failed"
    elif command -v chkconfig >/dev/null 2>&1; then
      fx_run "chkconfig --add vnm-agent" -- chkconfig --add vnm-agent || warn "chkconfig failed"
    fi
    fx_run "start vnm-agent (SysV)" -- "$INITD" start || { err "vnm-agent failed to start"; exit 1; }
    ok "SysV service vnm-agent installed + started (/etc/init.d/vnm-agent)"
  fi
}

# ─────────────────────────────────────────────────────────────────────────────
# 6. ALL-IN-ONE: panel + registered local node agent
# ─────────────────────────────────────────────────────────────────────────────
install_all() {
  install_panel
  printf '\n'
  line
  printf '   %s\n' "$(grad_text aurora "◆ PHASE 2 — register this host as a NODE on the fresh panel")"
  line

  STEP_NO=0; STEP_TOTAL=4
  hdr "Register local node in the panel database"
  local PANEL_DIR="$PANEL_RESULT_DIR"
  local DB_FILE="${PANEL_DIR}/data/vnm.db"
  if [ ! -f "$DB_FILE" ]; then
    # panel may not have created the DB yet (first boot) — give it a moment
    local t; for t in 1 2 3 4 5; do [ -f "$DB_FILE" ] && break; sleep 1; done
  fi
  if [ ! -f "$DB_FILE" ]; then
    err "panel database not found at ${DB_FILE}"
    sub "continue manually: Admin → Nodes → Add Node, then re-run with --role node"
    exit 1
  fi
  local HOSTN; HOSTN="$(hostname -s 2>/dev/null || echo node)"
  local REGISTER_OUT
  REGISTER_OUT="$(node - "$DB_FILE" "$HOSTN" <<'NODE_EOF'
const path = require('path');
const sqlite3 = require(path.join(path.dirname(process.argv[2]), '..', 'node_modules', 'sqlite3'));
const crypto = require('crypto');
const db = new sqlite3.Database(process.argv[2]);
const name = process.argv[3] || ('node-' + Math.random().toString(36).slice(2, 8));
db.serialize(() => {
  db.all(`SELECT name FROM sqlite_master WHERE type='table' AND name='nodes'`, (e, rows) => {
    if (!rows || !rows.length) { console.error('NODES_TABLE_MISSING'); process.exit(1); }
    db.get(`SELECT id FROM nodes WHERE mode='remote' ORDER BY id DESC LIMIT 1`, (e2, existing) => {
      const insert = () => db.run(
        `INSERT INTO nodes (name, mode, status) VALUES (?, 'remote', 'pending')`,
        [name], function () {
          const id = this.lastID;
          const token = 'vnm_agent_' + id + '_' + crypto.randomBytes(24).toString('hex');
          const hash = crypto.createHash('sha256').update(token).digest('hex');
          db.run(`UPDATE nodes SET agent_token_hash = ? WHERE id = ?`, [hash, id], () => {
            console.log('OK ' + id + ' ' + token);
            db.close();
          });
        });
      if (existing && existing.id) {
        db.get(`SELECT agent_token_hash FROM nodes WHERE id = ?`, [existing.id], (e3, row) => {
          if (row && row.agent_token_hash) { console.log('EXISTS ' + existing.id); db.close(); return; }
          insert();
        });
      } else insert();
    });
  });
});
NODE_EOF
)" 2>>"$LOG_FILE" || REGISTER_OUT=""
  local NODE_ID TOKEN
  case "$REGISTER_OUT" in
    OK\ *)  set -- $REGISTER_OUT; NODE_ID="$2"; TOKEN="$3" ;;
    EXISTS*) warn "a remote node is already registered — generating a fresh token for it"
             NODE_ID="${REGISTER_OUT#EXISTS }"
             TOKEN="$(node - "$DB_FILE" "$NODE_ID" <<'NODE_EOF'
const path = require('path');
const sqlite3 = require(path.join(path.dirname(process.argv[2]), '..', 'node_modules', 'sqlite3'));
const crypto = require('crypto');
const db = new sqlite3.Database(process.argv[2]);
const id = parseInt(process.argv[3], 10);
const token = 'vnm_agent_' + id + '_' + crypto.randomBytes(24).toString('hex');
const hash = crypto.createHash('sha256').update(token).digest('hex');
db.run(`UPDATE nodes SET agent_token_hash = ?, status='pending' WHERE id = ?`, [hash, id], () => {
  console.log(token); db.close();
});
NODE_EOF
)" 2>>"$LOG_FILE" || TOKEN="" ;;
    *) err "node registration failed: ${REGISTER_OUT:-<no output>}"
       sub "continue manually: Admin → Nodes → Add Node, then: bash vnm-installer.sh --role node"
       exit 1 ;;
  esac
  [ -n "$TOKEN" ] || { err "token generation failed"; exit 1; }
  ok "Node #${NODE_ID} registered in the panel database"

  hdr "Install the agent on this host"
  local PORT_FROM_ENV; PORT_FROM_ENV="$(sed -n 's/^PORT=//p' "${PANEL_DIR}/.env" | tail -n1 | tr -d '[:space:]')"
  PORT_FROM_ENV="${PORT_FROM_ENV:-8080}"
  install_agent "http://127.0.0.1:${PORT_FROM_ENV}" "$TOKEN"

  hdr "End-to-end check"
  sleep 2
  local STATUS_ROW
  STATUS_ROW="$(node - "$DB_FILE" <<'NODE_EOF'
const path = require('path');
const sqlite3 = require(path.join(path.dirname(process.argv[2]), '..', 'node_modules', 'sqlite3'));
const db = new sqlite3.Database(process.argv[2]);
db.get(`SELECT id, name, status FROM nodes WHERE mode='remote' ORDER BY id DESC LIMIT 1`, (e, row) => {
  console.log(row ? row.id + ' ' + row.name + ' ' + row.status : 'NONE');
  db.close();
});
NODE_EOF
)" 2>>"$LOG_FILE" || STATUS_ROW="ERR"
  case "$STATUS_ROW" in
    *" online"*) ok "Node is ${E_GRN}ONLINE${E_RESET} in the panel — agent connected end-to-end" ;;
    *" pending"*|*" offline"*) warn "node not online yet (${STATUS_ROW}) — the agent retries automatically; check Admin → Nodes" ;;
    *) warn "could not read node status (${STATUS_ROW})" ;;
  esac

  finale "✔  A L L - I N - O N E   READY"
  printf '     %sPanel%s      %s\n' "$E_DIM" "$E_RESET" "$PANEL_RESULT_URL"
  printf '     %sNode%s       #%s registered + agent installed at %s\n' "$E_DIM" "$E_RESET" "$NODE_ID" "${AGENT_RESULT_DIR:-}"
  printf '     %sMode%s       %s (service manager: %s)\n' "$E_DIM" "$E_RESET" "$MODE_EFFECTIVE" "$DET_INIT_PRETTY"
  printf '     %sLogin%s      admin / password printed in the service logs%s\n' "$E_DIM" "$E_RESET" "$E_BOLD"
  printf '\n%s\n' "$E_RESET"
}

# ─────────────────────────────────────────────────────────────────────────────
# 7. MANAGE / UNINSTALL
# ─────────────────────────────────────────────────────────────────────────────
do_manage() {
  local -a found=()
  local -a labels=()
  local P_DIR="${INSTALL_DIR:-/opt/vnm-panel}"; [ "$ROOTLESS" = 1 ] && P_DIR="${INSTALL_DIR:-$HOME/.vnm-panel}"
  local A_DIR="/opt/vnm-agent"; [ "$ROOTLESS" = 1 ] && A_DIR="$HOME/.vnm-agent"
  [ -f "${P_DIR}/vnmctl" ] && { found+=("panel"); labels+=("Panel  — ${P_DIR}"); }
  [ -f "${A_DIR}/vnmagentctl" ] && { found+=("agent"); labels+=("Agent  — ${A_DIR}"); }
  if [ ${#found[@]} -eq 0 ]; then
    err "No VNM installation found (looked in ${P_DIR} and ${A_DIR})"
    info "Install first:  bash vnm-installer.sh"
    exit 1
  fi
  local -a actions=("status" "start" "stop" "restart" "logs" "upgrade" "uninstall")
  printf '\n   %s\n' "$(grad_text aurora "◆ VNM MANAGE")"
  local i=1
  for l in "${labels[@]}"; do printf '   %s) %s\n' "$i" "$l"; i=$((i+1)); done
  printf '\n'
  ask "Which component? (${found[*]})" "${found[0]}"
  local target="$REPLY"
  case "$target" in panel|agent|1|2) ;; *) err "unknown component '$target'"; exit 2 ;; esac
  case "$target" in 1) target="panel" ;; 2) target="agent" ;; esac
  [ -f "${P_DIR}/vnmctl" ] || [ "$target" = "agent" ] || { err "panel not installed"; exit 1; }
  [ -f "${A_DIR}/vnmagentctl" ] || [ "$target" = "panel" ] || { err "agent not installed"; exit 1; }
  ask "Action (status|start|stop|restart|logs|upgrade|uninstall)" "status"
  local action="$REPLY"
  local CTL; [ "$target" = "panel" ] && CTL="${P_DIR}/vnmctl" || CTL="${A_DIR}/vnmagentctl"
  case "$action" in
    status|start|stop|restart|mode) exec "$CTL" "$action" ;;
    logs) exec "$CTL" logs ;;
    upgrade)
      if [ "$target" = "panel" ]; then
        VNM_ROLE=panel; INSTALL_DIR="$P_DIR"; resolve_mode; install_panel
      else
        err "agent upgrade: re-run  bash vnm-installer.sh --role node  (config is kept)"
        exit 1
      fi ;;
    uninstall) do_uninstall "$target" ;;
    *) err "unknown action '$action'"; exit 2 ;;
  esac
}

do_uninstall() { # $1 = panel|agent|"" (both)
  local target="${1:-}"
  if [ -z "$target" ]; then
    ask "Uninstall what? (panel|agent|both)" "both"
    target="$REPLY"
  fi
  local P_DIR="${INSTALL_DIR:-/opt/vnm-panel}"; [ "$ROOTLESS" = 1 ] && P_DIR="${INSTALL_DIR:-$HOME/.vnm-panel}"
  local A_DIR="/opt/vnm-agent"; [ "$ROOTLESS" = 1 ] && A_DIR="$HOME/.vnm-agent"
  confirm "This REMOVES VNM ${target} (VM disks & databases are NOT deleted). Continue?" "no" || { info "aborted — nothing was touched"; exit 0; }
  if [ "$target" = "panel" ] || [ "$target" = "both" ]; then
    if [ -f "${P_DIR}/vnmctl" ]; then
      "${P_DIR}/vnmctl" stop 2>/dev/null || systemctl stop vnm-panel 2>/dev/null || true
      if [ "$ROOTLESS" = 0 ]; then
        systemctl disable vnm-panel >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/vnm-panel.service" "/etc/init.d/vnm-panel"
        systemctl daemon-reload >/dev/null 2>&1 || true
        command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f vnm-panel remove >/dev/null 2>&1 || true
        crontab -u vnm -l 2>/dev/null | grep -vF "${P_DIR}/vnmctl start" | crontab -u vnm - 2>/dev/null || true
      fi
      mv "${P_DIR}" "${P_DIR}.removed-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
      ok "panel removed (kept as ${P_DIR}.removed-<ts> — delete it to free space)"
    else
      warn "panel not found at ${P_DIR} — nothing to remove"
    fi
  fi
  if [ "$target" = "agent" ] || [ "$target" = "both" ]; then
    [ -f "${A_DIR}/vnmagentctl" ] && {
      "${A_DIR}/vnmagentctl" stop 2>/dev/null || systemctl stop vnm-agent 2>/dev/null || true
      if [ "$ROOTLESS" = 0 ]; then
        systemctl disable vnm-agent >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/vnm-agent.service" "/etc/init.d/vnm-agent"
        systemctl daemon-reload >/dev/null 2>&1 || true
        command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f vnm-agent remove >/dev/null 2>&1 || true
        rm -f /etc/vnm-agent/config.json /etc/vnm-agent/agent.env; rmdir /etc/vnm-agent 2>/dev/null || true
        crontab -u vnm-agent -l 2>/dev/null | grep -vF "${A_DIR}/vnmagentctl start" | crontab -u vnm-agent - 2>/dev/null || true
      else
        rm -f "$HOME/.config/vnm-agent/agent.env" "$HOME/.config/vnm-agent/config.json"
        rmdir "$HOME/.config/vnm-agent" 2>/dev/null || true
        rmdir "$HOME/.config" 2>/dev/null || true
      fi
      mv "${A_DIR}" "${A_DIR}.removed-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
      ok "agent removed (kept as ${A_DIR}.removed-<ts>; VMs inside were NOT deleted)"
    } || warn "agent not found at ${A_DIR}"
  fi
  finale "VNM uninstalled"
}

# ─────────────────────────────────────────────────────────────────────────────
# 8. MAIN
# ─────────────────────────────────────────────────────────────────────────────
cleanup() {
  spin_stop 2>/dev/null || true
  printf '%s' "$C_SHOW"
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'printf "\n%sInterrupted — nothing half-installed that a re-run cannot finish.%s\n" "$E_YLW" "$E_RESET"; exit 130' INT TERM

banner_animated
if [ "$FX_LEVEL" -ge 3 ] && [ "$VNM_FX_FAST" != "1" ]; then
  printf '   '
  type_out "initializing installer engine · probing hardware · loading gradients …"
  printf '\n\n'
fi

detect_system
resolve_mode

# role selection
if [ -n "$VNM_ROLE" ]; then
  ROLE="$VNM_ROLE"
else
  if menu_select \
    "WHAT ARE WE INSTALLING ON THIS HOST?" \
    "🖥   Control Panel        — web panel on THIS server" \
    "🌐   Node Agent           — VM worker for an EXISTING panel" \
    "🚀   All-in-One           — panel + local node agent together" \
    "🛠   Manage / Uninstall    — status · start/stop · upgrade · remove"; then
    case "$CHOICE" in
      0) ROLE="panel" ;;
      1) ROLE="node" ;;
      2) ROLE="all" ;;
      3) ROLE="manage" ;;
    esac
  else
    printf '\n%sNo terminal for the menu.%s\n' "$E_YLW" "$E_RESET" >&2
    printf 'Scripted use:  VNM_ROLE=panel|node|all|manage bash vnm-installer.sh   (see --help)\n' >&2
    exit 2
  fi
fi

case "$ROLE" in
  panel)     install_panel ;;
  node)      install_agent ;;
  all)       install_all ;;
  manage)    do_manage ;;
  uninstall) do_uninstall "${VNM_UNINSTALL_TARGET:-}" ;;
  *) err "Unknown role '$ROLE' (panel|node|all|manage)"; exit 2 ;;
esac

printf '   %sLog:%s %s\n' "$E_DIM" "$E_RESET" "$LOG_FILE"
