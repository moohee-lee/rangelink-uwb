# 1. Build the firmware and flash the board

**English** | [한국어](1-firmware.ko.md)

These steps are for macOS. Paste each command block into the **Terminal** app.
If an error appears, do not move on. Check [Troubleshooting](#troubleshooting) at the bottom.

## 1-1. Install programs (once)

1. Run the install command shown on the [Homebrew](https://brew.sh) home page in Terminal.
2. Install the required programs.

   ```bash
   xcode-select --install
   brew install python@3.13
   brew install --cask temurin@25 android-studio
   ```

   If `xcode-select` says "already installed", just continue. Enter your Mac password if asked.
   Use Python **3.13** exactly. Newer versions are not supported by the ESP32 build tools.
3. Open Android Studio and finish the first setup with **Standard**.
4. In **More Actions → SDK Manager**, check the items below and press **Apply**.
   - **SDK Platforms**: API Level **37**
   - **SDK Tools**: **Android SDK Platform-Tools**

> The build script makes both the board firmware and the Android app, so Android Studio is needed too.

## 1-2. Get the source (once)

Copy the address from the **Code** button on the GitHub repository page and put it in place of `REPOSITORY_URL`.

```bash
cd ~
git clone REPOSITORY_URL rangelink
cd ~/rangelink
python3.13 -m venv .venv
.venv/bin/python -m pip install -r tools/requirements.txt
```

## 1-3. Prepare the terminal (every new terminal)

```bash
cd ~/rangelink
source .venv/bin/activate
export JAVA_HOME="$(/usr/libexec/java_home -v 25)"
export ANDROID_HOME="$HOME/Library/Android/sdk"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$PATH"
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt 2>/dev/null)"
```

The last line starts working after you create the kit in 1-4.

## 1-4. Create the kit (once)

The kit is a folder with the board's certificates and keys. The board, app, and driver all use this kit.

```bash
mkdir -p -m 700 ~/RangeLinkPrivate
python firmware/scripts/prepare_integration_kit.py create \
  --output-root ~/RangeLinkPrivate/kits --acknowledge-test-only \
  | sed -n 's/^Kit: //p' > ~/RangeLinkPrivate/kit-path.txt
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt)"
ls "$KIT"
```

Success if you see `generated  integration-kit.json  private  public`.

> Run this **only once**. If you make a new kit, you must reinstall the firmware, app, and driver.
> Keep the `~/RangeLinkPrivate` folder safe and do not delete it.

## 1-5. Build

```bash
./firmware/scripts/build_integration.sh "$KIT"
```

The first build downloads tools and can take 10 minutes or more.
Success if the last lines show `RangeLink integration build: PASS`.

| Output | Location |
| --- | --- |
| Firmware | `firmware/.pio/build/rangelink_integration/firmware.bin` |
| Android app | `android/app/build/outputs/apk/integration/debug/app-integration-debug.apk` |

## 1-6. Flash the board

1. Connect the board with USB. Close any serial monitor program.
2. Find the board's port.

   ```bash
   ls /dev/cu.usbserial-*
   ```

3. Set `BOARD_PORT` to the name shown, then back up the board. The backup takes a few minutes.

   ```bash
   BOARD_PORT=/dev/cu.usbserial-0001   # replace with the name shown above
   mkdir -p ~/RangeLinkPrivate/backups
   BACKUP="$HOME/RangeLinkPrivate/backups/board-$(date +%Y%m%d-%H%M%S).bin"
   ./firmware/scripts/backup_lab_board.sh "$BACKUP" "$BOARD_PORT"
   ```

4. Install the firmware. It builds once more and then writes to the board.

   ```bash
   ./firmware/scripts/upload_integration.sh --kit "$KIT" --backup "$BACKUP" "$BOARD_PORT"
   ```

Done when you see `Integration firmware and disposable NVS uploaded.`

Next: [2. Install the SmartThings driver and add the board](2-smartthings.md)

## Update only the firmware

Use this after changing the source, to replace only the firmware and **keep** Wi-Fi, SmartThings, and phone registrations.
Use it only on a board that finished 1-6. Set `BOARD_PORT` as in 1-6.

```bash
./firmware/scripts/build_integration.sh "$KIT"
firmware/.integration-pio/penv/bin/python \
  firmware/.integration-pio/packages/tool-esptoolpy/esptool.py \
  --chip esp32 --port "$BOARD_PORT" --baud 115200 \
  write-flash 0x30000 firmware/.pio/build/rangelink_integration/firmware.bin
```

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `Python version must be 3.10 … 3.14` | Run `rm -rf .venv firmware/.integration-pio`, then repeat 1-2 from the `python3.13` line |
| `Run the repository Python environment setup first.` | Run the `venv` and `pip` commands in 1-2 again |
| Java or SDK error | Check the SDK install in 1-1, then run 1-3 again |
| `integration output root must be … mode 700` | Run `chmod 700 ~/RangeLinkPrivate/kits` and try again |
| Port does not appear | Use a USB cable that carries data and try another USB port |
| Stuck at `Connecting...` | Hold the [FLASH button](../README.md#board-flash-button) (or connect IO0 to GND) and run again. Release once it connects |
| Keeps rebooting, PSRAM error | Check that the board is ESP32-WROVER (16MB, PSRAM) |
