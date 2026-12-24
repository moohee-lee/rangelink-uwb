# 3. Install the Android app and link your phone

**English** | [한국어](3-android.ko.md)

Do this after [step 1](1-firmware.md) and [step 2](2-smartthings.md).
You need a phone with Android 12 or later that supports UWB.

## 3-1. Get the app

The step 1 build already made the app.

```text
android/app/build/outputs/apk/integration/debug/app-integration-debug.apk
```

To rebuild only the app, run [1-3 Prepare the terminal](1-firmware.md#1-3-prepare-the-terminal-every-new-terminal) first, then:

```bash
TRUST="$KIT/public/android-trust.properties"
(cd android && ./gradlew assembleIntegrationDebug \
  -PRANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64="$(sed -n 's/^RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64=//p' "$TRUST")" \
  -PRANGELINK_PRODUCT_CA_DER_BASE64="$(sed -n 's/^RANGELINK_PRODUCT_CA_DER_BASE64=//p' "$TRUST")")
```

Success if you see `BUILD SUCCESSFUL`.

## 3-2. Install on the phone

1. On the phone, tap **Settings → About phone → Software information → Build number** 7 times. Developer options turn on.
2. Turn on **Settings → Developer options → USB debugging**.
3. Connect the phone with USB and tap **Allow USB debugging** on the phone.
4. Install from Terminal. (Run [1-3 Prepare the terminal](1-firmware.md#1-3-prepare-the-terminal-every-new-terminal) first.)

   ```bash
   adb devices
   adb install -r android/app/build/outputs/apk/integration/debug/app-integration-debug.apk
   ```

Done when `adb devices` lists your phone as `device` and the install prints `Success`.
The **RangeLink Integration** app appears on the phone.

## 3-3. Link your phone

You must have set the Phone registration password in [2-9](2-smartthings.md#2-9-add-the-board-to-smartthings-once).

1. Turn on **Bluetooth** and **UWB** on the phone. (Samsung: Settings → Connections → UWB)
2. Hold the board's **FLASH button for 3 seconds**, then release. Linking is allowed for 2 minutes. ([Button location](../README.md#board-flash-button))
3. Open the **RangeLink Integration** app and allow all permissions it asks for.
4. Pick the board in the device chooser.
5. Enter a **Phone alias** and the **Phone registration password**, then tap **연동하기** (Link).
6. Done when the distance screen opens. The first time can take about 1 minute.
7. If the app asks about battery settings, set it to **Unrestricted**. This keeps the connection while the screen is off.

A device named after your **phone alias** appears in the SmartThings app automatically and shows the distance (cm) and ranging state.
One board can register up to 8 phones.

## 3-4. Routine example

"Turn on the light when my phone is within 1 m"

1. In SmartThings, go to **Routines → Add → If: Device status** and pick your phone device.
2. Add **Distance ≤ 100**. The unit is cm.
3. Add **Ranging state = Ranging** for the same device and choose **All conditions are met**.
4. Add the action to run and save.

## Unlink

Delete the phone device in the SmartThings app. The board's registration is removed too.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `adb: command not found` | Run [1-3 Prepare the terminal](1-firmware.md#1-3-prepare-the-terminal-every-new-terminal) |
| `unauthorized` | Allow USB debugging on the phone |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | An app built on another computer is installed. Uninstall it, install again, and link again |
| Board not found | Check Bluetooth and permissions. If 2 phones are already connected, disconnect one |
| Board verification fails | Check that the app and board were built with the same kit |
| Wrong password | Check the password set in SmartThings. If it keeps failing, wait 5 minutes and retry |
| Registration time expired | Hold FLASH 3 s, then tap **Try again** |
| Distance stops updating | Check UWB and app permissions, then reopen the app |
