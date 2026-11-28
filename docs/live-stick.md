# The USB stick

Boot any PC from the stick to check it: hardware, drive health, temperatures, a quick benchmark. The report goes home to the hub. The stick never changes anything on the PC.

![The stick's screen](images/stick-online.png)

## Build it

```sh
# On the hub's Add page press "Make a stick key" and save the file it shows as stick.yaml
scripts/build-live.sh --config stick.yaml          # build/auto-live.img (1 GB)
sudo dd if=build/auto-live.img of=/dev/sdX bs=4M conv=fsync   # or Rufus / Etcher in DD mode
```

It's Alpine Linux 3.24 (standard, x86_64, checked by SHA-256) with the agent and smartctl added. It's one FAT32 partition called `AUTO` that boots on BIOS and UEFI. Any computer can open it. `auto/agent.yaml` is the stick key file. If you leave out `--config`, drop the file there later. Without a key, the stick still checks the PC and shows the QR code below.

A stick key is good for 90 days and any number of PCs, but they only ever look. The same PC booted again comes back as the same machine (it goes by the serial number). If the stick gets lost, revoke the key on the Add page.

Secure Boot: Alpine's boot loader isn't signed by Microsoft, so turn Secure Boot off in the PC's setup to boot the stick.

## Getting online without Wi-Fi details

Nothing on the stick holds a network name or password. Pick one of these:

1. **Ethernet.** Plug in a cable and it gets an address by DHCP. Common USB Ethernet dongles work too.
2. **Phone USB tethering.** Plug the phone in with a USB cable and turn on *USB tethering* (Android: Settings > Network > Hotspot & tethering; iPhone: Personal Hotspot, then trust the computer). The stick picks it up within a few seconds, even when the phone is plugged in after boot. No SSID is needed, and it works away from home.
3. **Wi-Fi, for this boot only.** Press Alt+F2, log in as `root` and run `auto-wifi`. It scans, asks for the name and password, and keeps them in memory. Some Wi-Fi cards need firmware the stick doesn't have. If so, use 1 or 2.

The stick tries the hub's home address first, then the public one (`AUTO_PUBLIC_URL`, such as a Cloudflare tunnel). So phone tethering works anywhere.

## No network at all

The screen shows a QR code of the report. It also saves the same code to `AUTO-OFFLINE.txt` at the top of the stick, plus a full `latest.json` per machine under `auto/machines/`. To get the report in:

- **Scan the QR code** with the phone's camera, copy the text (it starts with `AUTO1:`) and paste it on the hub's **Add a machine** page under *Report from a machine with no network*.
- Or plug the stick into any computer later and paste the lines from `AUTO-OFFLINE.txt`.

If the stick gets online later, the full reports it saved go up on their own.

![No network: the QR code to scan](images/stick-offline.png)

## Other screens

- Alt+F1: the A.U.T.O screen.
- Alt+F2, Alt+F3: root shells. Try `auto-agent once` (the full look as JSON), `auto-agent qr`, or `smartctl -a /dev/sda`.
