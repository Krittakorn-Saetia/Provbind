#!/usr/bin/env bash
# The live demo as a video of a minute or less, in one full-screen terminal on the demo VM
# (docs/LIVE-DEMO.md, "A one-minute video"):
#
#   scripts/live-demo-video.sh         the video: the dataset folders (FOLDER_S s), the data we used while
#                                      PROVBIND restarts (DATA_S s), then the board, live, until the last step
#                                      is done; the last frame stays until you press a key (make live-demo-video)
#   scripts/live-demo-video.sh check   is the terminal big enough, and is everything ready? (reads only)
#
# Start the screen recorder when the script asks, record, then stop it on the last frame. The demo runs
# with FRESH=1, PAUSE=5 and the changed log held 6 s on the board; every other setting comes from
# testbed/live-demo.conf, and any of them can be given: make live-demo-video PAUSE=3 ATTACK=overwrite.
# FOLDER_S (default 5; 0 leaves it out) is how long the dataset folders show, before the demo starts;
# DATA_S (default 8) is how long the data screen stays at least. The presenter terminal's output goes
# to <run folder>.video.log (./run-demo.video.log). The terminal must be at least 180 x 45, so that the
# board has two columns with the data and the services' activity.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

: "${PROVBIND_RUN:=./run-demo}"
: "${FOLDER_S:=5}"                     # the dataset folders, as files, before the demo starts (0: none)
: "${DATA_S:=8}"                       # the data screen stays at least this long (it covers the restart)
: "${HOLD_S:=2}"                       # the board keeps following this long after the demo ends
: "${MIN_COLS:=180}"                   # the board's two columns, with the data and the activity
: "${MIN_ROWS:=45}"
: "${VIDEO_DEMO_CMD:=scripts/live-demo.sh run}"     # the demo (the tests put a stand-in here)
export PROVBIND_RUN
export PAUSE="${PAUSE:-5}" LOG_HOLD_S="${LOG_HOLD_S:-6}" FRESH=1 AUTO=0     # 5 s: time to say each step
VIDEO_LOG=$PROVBIND_RUN.video.log

if [ -t 1 ]; then B=$'\033[1m'; D=$'\033[2m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; N=$'\033[0m'
else B=; D=; G=; R=; Y=; N=; fi
ok() { printf '      %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '      %s!%s %s\n' "$R" "$N" "$*"; }
maybe() { printf '      %s-%s %s\n' "$Y" "$N" "$*"; }

validate_video() {         # the video's own settings; the demo's are checked by scripts/live-demo.sh
  local k bad=()
  for k in FOLDER_S DATA_S HOLD_S MIN_COLS MIN_ROWS; do
    case "${!k}" in ''|*[!0-9]*) bad+=("$k=${!k}: use a whole number") ;; esac
  done
  if [ "${#bad[@]}" -gt 0 ]; then printf 'live-demo-video: %s\n' "${bad[@]}" >&2; exit 2; fi
  scripts/live-demo.sh settings > /dev/null      # stops with a message when a demo setting cannot be used
}

term_size() {              # "COLUMNS ROWS" of this terminal; without one, $COLUMNS and $LINES
  local size
  if size=$(stty size 2>/dev/null < /dev/tty) && [ -n "$size" ]; then echo "${size#* } ${size% *}"; return 0; fi
  echo "${COLUMNS:-0} ${LINES:-0}"
}

check_size() {             # is the terminal at least MIN_COLS x MIN_ROWS?
  local cols rows
  read -r cols rows <<< "$(term_size)"
  if [ "$cols" -ge "$MIN_COLS" ] && [ "$rows" -ge "$MIN_ROWS" ]; then
    if [ "$cols" -ge $((MIN_COLS + 20)) ] && [ "$rows" -ge $((MIN_ROWS + 4)) ]; then
      ok "the terminal is ${cols}×${rows}: big enough for the video (${MIN_COLS}×${MIN_ROWS} or more);" \
         "for larger text, Ctrl and + while this still says ✓"
    else
      ok "the terminal is ${cols}×${rows}: big enough for the video (${MIN_COLS}×${MIN_ROWS} or more)"
    fi
    return 0
  fi
  warn "the terminal is ${cols}×${rows}: the video needs ${MIN_COLS}×${MIN_ROWS} or more. Make it full screen" \
       "(F11), then the font smaller (Ctrl+-) until this says ✓"
  return 1
}

check_video() {
  local missing=0
  validate_video
  echo "${B}video${N}"
  check_size || missing=1
  if python3 -c 'import eval.demo_board, eval.demo_data, eval.demo_log' >/dev/null 2>&1; then
    ok "the screens' modules import (the data screen, the board, its activity)"
  else
    warn "the screens' modules do not import: python3 -c 'import eval.demo_board' says why"
    missing=1
  fi
  if command -v script >/dev/null 2>&1; then
    ok "script is installed: the demo gets a terminal of its own, which Falco's shell rule needs"
  else
    maybe "script is not installed (package bsdutils): the shell act may show no Falco alert (optional)"
  fi
  scripts/live-demo.sh check || missing=1
  return "$missing"
}

# --- the video ------------------------------------------------------------------------------------
DEMO_PID=
start_demo() {             # the demo in the background, its output in VIDEO_LOG
  if command -v script >/dev/null 2>&1; then
    # a terminal of its own: `kubectl exec -it` needs one for Falco's shell rule, and it must not touch
    # the terminal the board draws on. script gives it no size (0 x 0) when its own input is not a terminal
    SHELL=$(command -v bash) script -qefc "stty cols 120 rows 40 2>/dev/null; $VIDEO_DEMO_CMD" "$VIDEO_LOG" \
      < /dev/null > /dev/null 2>&1 &
  else
    setsid bash -c "$VIDEO_DEMO_CMD" < /dev/null > "$VIDEO_LOG" 2>&1 &
  fi
  DEMO_PID=$!
}

stop_demo() {              # Ctrl+C: end the demo too; PROVBIND's services keep running, as after make live-demo
  [ -n "$DEMO_PID" ] || return 0
  kill "$DEMO_PID" 2>/dev/null || true
  kill -- "-$DEMO_PID" 2>/dev/null || true       # without script: the demo's whole session
  wait "$DEMO_PID" 2>/dev/null || true
  DEMO_PID=
}

new_steps() {              # EPOCH: has the new run folder listed its steps since EPOCH?
  local at
  at=$(stat -c %Y "$PROVBIND_RUN/logs/demo-steps.jsonl" 2>/dev/null) && [ "$at" -ge "$1" ]
}

wait_for_run() {           # EPOCH: DATA_S s at least, and until the new run folder lists its steps
  local i=0 least=$((DATA_S * 5)) most=$(( (DATA_S + 180) * 5 ))
  while [ "$i" -lt "$least" ] || ! new_steps "$1"; do
    kill -0 "$DEMO_PID" 2>/dev/null || return 0    # the demo stopped early: the board shows how far it got
    [ "$i" -lt "$most" ] || return 0
    sleep 0.2
    i=$((i + 1))
  done
}

cursor_back() { if [ -t 1 ]; then printf '\033[?25h'; fi; }
stopped() { stop_demo; cursor_back; echo; echo "live-demo-video: stopped" >&2; exit 130; }

run_video() {
  local cols rows epoch took status=0
  validate_video
  read -r cols rows <<< "$(term_size)"
  if [ "$cols" -lt "$MIN_COLS" ] || [ "$rows" -lt "$MIN_ROWS" ]; then
    echo "live-demo-video: the terminal is ${cols}×${rows}; the video needs ${MIN_COLS}×${MIN_ROWS} or more." >&2
    echo "  Make it full screen (F11), then the font smaller (Ctrl+-) until make live-demo-video-check says ✓." >&2
    exit 2
  fi
  trap cursor_back EXIT
  trap stopped INT TERM
  if [ -t 0 ] && [ -t 1 ]; then
    echo "${B}PROVBIND video${N} ${D}· terminal ${cols}×${rows} ✓ · about 50 s · PAUSE=$PAUSE · the demo's output: $VIDEO_LOG${N}"
    read -r -p "Start the screen recorder, then press Enter. (Ctrl+C stops.) " _ || true
  fi
  if [ -t 1 ]; then printf '\033[?25l\033[2J\033[H'; fi      # hide the cursor, clear the screen
  SECONDS=0
  if [ "$FOLDER_S" -gt 0 ]; then                             # the dataset folders, before the demo starts
    python3 -m eval.demo_data --page files --run "$PROVBIND_RUN" || true
    sleep "$FOLDER_S"
    if [ -t 1 ]; then printf '\033[2J\033[H'; fi
  fi
  python3 -m eval.demo_data --video --run "$PROVBIND_RUN" || true   # before the run folder is replaced
  epoch=$(date +%s)
  start_demo
  wait_for_run "$epoch"
  python3 -m eval.demo_board --run "$PROVBIND_RUN" --follow --until-pid "$DEMO_PID" --hold "$HOLD_S" || true
  took=$SECONDS
  wait "$DEMO_PID" || status=$?
  DEMO_PID=
  if [ -t 0 ] && [ -t 1 ]; then              # the last frame stays: stop the recorder, then press a key
    read -rsn1 _ || true
    while read -rst 0.05 -n1 _; do :; done   # the rest of a key that sends several characters
  fi
  cursor_back
  echo
  if [ "$status" != 0 ]; then
    echo "live-demo-video: the demo stopped with status $status after ${took} s; the end of $VIDEO_LOG:" >&2
    tail -n 15 "$VIDEO_LOG" >&2 || true
    return "$status"
  fi
  echo "video: ${took} s from the first screen to the last frame · the demo's output: $VIDEO_LOG"
  if [ "$took" -gt 58 ]; then
    echo "  over a minute with the recorder's start and stop: try PAUSE=3, or one act less, e.g." \
         "make live-demo-video ACTS=\"envelope trust attack log\""
  fi
}

[ "${BASH_SOURCE[0]}" = "$0" ] || return 0     # sourced (the tests): the functions only

case "${1:-run}" in
  run) run_video ;;
  check) check_video ;;
  help|-h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" ;;
  *) echo "unknown command: $1 (try: run, check, help)" >&2; exit 2 ;;
esac
