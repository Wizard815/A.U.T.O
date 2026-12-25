# Spare Key: set a new PIN on a locked Android device

FindMyDevice (FMD) can locate, lock and wipe a lost Android device, but it can't unlock one.
Spare Key does only that. The device's screen stays locked; you type the new PIN on it.

The app is in [`sparekey/`](../sparekey). It is separate from the A.U.T.O hub and agent, and
never talks to them.

## How it works

1. On the tablet, Spare Key makes a **recovery phrase** and shows it once. You save it in your password manager.
2. On your phone, the same app takes the phrase and a new PIN, and sends one encrypted message.
3. The tablet checks a small relay (an [ntfy](https://ntfy.sh) server) about every 15 minutes, and when it gets a network. It sets the PIN and answers.

It is meant to work after a restart too, before anyone has typed the old PIN.

## What protects it

- Android needs a secret **reset token** to set a PIN. The tablet never saves it. It comes from the phrase, inside your message. Someone who opens up the tablet doesn't find it.
- The relay only sees encrypted text. It can hold a message back or delete it, not read or fake one.
- A message works once, and only for 7 days.
- Short and very simple PINs are refused.
- Release builds only use https.

## What can go wrong

- **No network, no unlock.** A tablet with no SIM must be on Wi-Fi it already knows.
- **Someone may have changed the tablet.** With an unlocked bootloader they can replace the system. Your message carries the reset token, so a changed tablet could use it to open your data. If a stranger had it, wipe it instead.
- **A ROM signed with Android's public test keys trusts anyone's apps too much.** Anyone can sign an app that such a ROM treats as part of the system. LineageOS GSIs are like this. Only install apps you trust, and don't count on Spare Key against a skilled thief.
- **Lost phrase, no spare key.** Nobody can recover it. Turn Spare Key off and on again to get a new one.
- **Anyone with both the phrase and the tablet can open it.**
- Android allows one "device owner" app per device. The lock screen may say the device belongs to an organisation.
- **Keep the signing key.** Android won't update the app with another key, and removing it means turning it off in the app first.

## Set up the relay

`sparekey/relay/` has an ntfy container and the proxy rule. The rule lets through only addresses
that start with `sparekey` and 32 characters made from the phrase, so nobody can use it as a
general ntfy server.

## Set up the tablet

Do this right after a factory reset, in this order, before any account, PIN or pattern is added:

1. Install the signed `SpareKey.apk`.
2. With USB debugging on: `adb shell dpm set-device-owner house.sparekey/.Admin`
3. Now set a PIN.
4. Open Spare Key, tap **Protect this device**, enter the relay address, and save the phrase.
5. Enter the PIN when Android asks. That switches the spare key on.
6. Test it before you rely on it: set a new PIN from your phone, restart the tablet, and test again.
7. Turn USB debugging off.

The order matters. When a device has a PIN and no device owner, Android 14 switches reset tokens
off for good at the first unlock. It needs no restart, and taking the PIN off again doesn't help. Making Spare Key device owner later still works, but it can't store its spare key.
Only another factory reset fixes that.

## Lost tablet, in order

1. Lock it with FMD, or wipe it if someone else may have it.
2. Wait for the answer, then remove its VPN key and logins. Doing that first can cut off the wipe.
3. Got it back and forgot the PIN? Use Spare Key. If a stranger had it, wipe it and reinstall the system.

FMD itself probably can't be reached after a restart until someone types the PIN, so a wipe may not arrive then.

## Build and test

```sh
cd sparekey && ./gradlew testDebugUnitTest lintDebug assembleDebug
scripts/e2e.sh   # needs an emulator and ntfy; GitHub runs it on every change
```

Debug builds also allow plain http to `10.0.2.2`, the emulator's name for your computer.
Release builds stay unsigned unless `SPAREKEY_KEYSTORE` and `SPAREKEY_KEYSTORE_PASSWORD` are set.
