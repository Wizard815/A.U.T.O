"""Taps through "Protect this device" on an emulator and saves the phrase for e2e.sh."""
import html
import os
import re
import subprocess
import sys
import time

ADB = os.environ.get("ADB", "adb")
def sh(c,t=120):
    return subprocess.run([ADB,'shell',c],capture_output=True,text=True,timeout=t).stdout
def dump():
    for _ in range(8):
        sh('rm -f /sdcard/d.xml; uiautomator dump /sdcard/d.xml'); x=sh('cat /sdcard/d.xml')
        if '<node' in x: return [(html.unescape(m[1]),m[2],m[3],list(map(int,re.findall(r'\d+',m[4])))) for m in re.finditer(r'<node[^>]*? text="([^"]*)" resource-id="([^"]*)" class="([^"]*)"[^>]*?bounds="([^"]*)"',x)]
        time.sleep(3)
    return []
def texts(): return [n[0] for n in dump() if n[0]]
def wait(s,t=150):
    e=time.time()+t
    while time.time()<e:
        d=dump()
        for n in d:
            if s.lower() in n[0].lower(): return n
        if any("isn't responding" in n[0] for n in d): tapn([n for n in d if n[0]=='Wait'][0])
        time.sleep(2)
    raise SystemExit(f'no "{s}": {[n[0] for n in dump()]}')
def tapn(n): b=n[3]; sh(f'input tap {(b[0]+b[2])//2} {(b[1]+b[3])//2}'); time.sleep(3)
def tap(s,t=150): tapn(wait(s,t))
def exact(s,t=120):
    e=time.time()+t
    while time.time()<e:
        for n in dump():
            if n[0]==s: return tapn(n)
        time.sleep(2)
    raise SystemExit(f'no exact {s}: {texts()}')
def fields(): return [n for n in dump() if n[2].endswith('EditText')]
def type_(i,s): tapn(fields()[i]); sh(f"input text '{s}'"); time.sleep(3)


relay, pin = sys.argv[1:3]
sh('settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0; svc power stayon true')
sh('input keyevent 224; input keyevent 82'); time.sleep(2); sh(f'input text {pin}; input keyevent 66'); time.sleep(3)
sh('am start -W -n house.sparekey/.MainActivity')
exact('Protect this device'); type_(0, relay); sh('input keyevent 111'); exact('Next')
wait('Save your recovery')
phrase = [t for t in texts() if re.fullmatch(r'(\w{4}-){6}\w{4}', t)][0]
open('/tmp/sparekey-phrase', 'w').write(phrase)
type_(0, phrase[-4:]); sh('input keyevent 111'); exact('I saved it'); time.sleep(5)
sh(f'input text {pin}'); sh('input keyevent 66')
wait('This device is protected')
print('ok    protected through the real screens')
