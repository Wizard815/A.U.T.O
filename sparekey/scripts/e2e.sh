#!/usr/bin/env bash
# End to end on a fresh emulator with a debug build (adb) with an ntfy server on this computer's port 8090:
#   ntfy serve --listen-http :8090 --cache-file /tmp/ntfy.db --cache-duration 168h
# It sets PINs on the emulator, so never point it at a real device.
set -u
adb=${ADB:-adb}; relay=http://10.0.2.2:8090; app=house.sparekey; fails=0
[ "$($adb shell getprop ro.kernel.qemu | tr -d '\r')$($adb shell getprop ro.boot.qemu | tr -d '\r')" ] || { echo "not an emulator, stopping"; exit 1; }
sh() { timeout "${T:-240}" $adb shell "$@" 2>&1 | tr -d '\r'; }
last() { $adb logcat -d -s SpareKeyTest SpareKey | tr -d '\r' | grep -E "$1" | tail -1; }
wait_log() { for _ in $(seq "${2:-60}"); do last "$1" | grep . && return 0; sleep 2; done; return 1; }
do_() { $adb logcat -c; sh "am broadcast --receiver-foreground -n $app/.TestSetup $*" >/dev/null; }
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1 (wanted '$3', got '$2')"; fails=1; fi; }
pin_is() { out=$(sh "locksettings verify --old $1"); echo "      verify $1: $out" >&2; echo "$out" | grep -c "verified successfully"; }
# What a new network would do. The job is gone once it has run, so it has to be scheduled again, not only forced.
kick() { sh "am broadcast --receiver-foreground -n $app/.TestSetup --es do network" >/dev/null; }

setup() {
  $adb install -r app/build/outputs/apk/debug/app-debug.apk | tail -1
  # In this order: with a PIN and no device owner, Android switches reset tokens off until a factory reset.
  sh "dpm set-device-owner $app/.Admin"
  sh "locksettings set-pin 135790"; check "the first PIN works" "$(pin_is 135790)" 1
  python3 scripts/protect.py $relay 135790 || exit 1 # taps through the real screens, saves the phrase
  # The phrase and the reset token must not be on the device, even for root.
  phrase=$(cat /tmp/sparekey-phrase); $adb root >/dev/null; sleep 3; $adb wait-for-device
  check "the phrase isn't saved on the device" "$(sh "grep -rl -e $phrase -e ${phrase//-/} /data/user/0/$app /data/user_de/0/$app" | wc -l)" 0
}
unlock() { # old PIN, new PIN
  phrase=$(cat /tmp/sparekey-phrase)
  $adb logcat -d -s SpareKey AndroidRuntime | tail -5 # what it did by itself so far
  do_ "--es do send --es server $relay --es phrase $phrase --es pin $2"; wait_log 'sent|failed'
  # The device may already have picked it up by itself; if not, do what a new network would.
  wait_log 'new PIN command' 5 || { kick; wait_log 'new PIN command' || $adb logcat -d | grep -iE 'sparekey|ResetPassword|LockSettings' | tail -30; }
  check "the new PIN works" "$(pin_is "$2")" 1
  check "the old PIN doesn't" "$(pin_is "$1")" 0
  do_ "--es do replies --es server $relay --es phrase $phrase"; check "the other device hears back" "$(wait_log 'replies' | grep -c 'ok=true')" 1
  $adb logcat -c; kick; sleep 10; check "the same message doesn't run twice" "$(last 'new PIN command' | wc -l)" 0
}
state() { sh "dumpsys activity users" | grep -m1 -o 'state=[A-Z_]*'; }
reboot() {
  $adb reboot; sleep 10; $adb wait-for-device
  until [ "$(sh getprop sys.boot_completed)" = 1 ]; do sleep 3; done; sleep 10
}

setup
echo "--- running device"; unlock 135790 "482913"
echo "--- after a restart, no PIN typed"; reboot
check "storage is still locked" "$(state)" "state=RUNNING_LOCKED"
unlock 482913 "blue-Horse7"
# Android opens the storage a moment after the reset. The screen must stay locked until someone types the new PIN.
for _ in $(seq 20); do [ "$(state)" = "state=RUNNING_UNLOCKED" ] && break; sleep 3; done
check "storage opens with the new PIN" "$(state)" "state=RUNNING_UNLOCKED"
screen_locked() { sh "dumpsys activity activities" | grep -m1 -oi 'KeyguardShowing=[a-z]*' | cut -d= -f2; }
check "the screen is still locked" "$(screen_locked)" true
sh "input keyevent 224; sleep 1; input keyevent 82; sleep 3; input text blue-Horse7; sleep 1; input keyevent 66" >/dev/null
for _ in $(seq 20); do [ "$(screen_locked)" = false ] && break; sleep 3; done
check "typing the new PIN unlocks the screen" "$(screen_locked)" false
exit $fails
