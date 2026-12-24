# RangeLink

**English** | [한국어](README.ko.md)

RangeLink measures the distance between an Android phone and a board with UWB and shows it in SmartThings.
You can build SmartThings routines such as "turn on the light when my phone is within 1 m".

```text
Android app ──(Bluetooth + UWB)──▶ ESP32 + DW3000 board ──(Wi-Fi)──▶ SmartThings Hub
                                                                  └─ distance (cm) and status per phone
```

## What you need

| Item | Details |
| --- | --- |
| Board | Makerfabs ESP32 UWB DW3000 (ESP32-WROVER, 16MB Flash, PSRAM) |
| Computer | macOS |
| Phone | Android 12 or later with UWB (e.g. Galaxy S25 Ultra) |
| SmartThings | A SmartThings Hub that supports Edge drivers, and a Samsung account |
| Network | 2.4 GHz Wi-Fi. The board and the Hub must be on the same router |
| Cables | USB cables that carry data (one for the board, one for the phone) |

## Install steps

Follow these in order.

1. [Build the firmware and flash the board](docs/1-firmware.md): this also builds the Android APK.
2. [Install the SmartThings driver and add the board](docs/2-smartthings.md)
3. [Install the Android app and link your phone](docs/3-android.md)

All three steps use the **same kit** you create in step 1. With different kits, the board, app, and driver cannot trust each other.

## Board FLASH button

It is the button labeled **FLASH** next to the USB connector. The **RST** button on the other side reboots the board.

![FLASH button and IO0, GND pins](docs/images/flash-button.svg)

The action runs when you **release** the button.

| Hold time | Action |
| --- | --- |
| 3 – 7 s | Allow phone linking (2 minutes) |
| 7 – 12 s | Allow SmartThings registration (2 minutes) |
| 12 s or more | Wi-Fi setup mode (turns on the `RL-SETUP-…` Wi-Fi) |

If the button does not work or is hard to reach inside a case, connect **IO0** and **GND** on the 12-pin row (J2) with an external button or a jumper wire.
The time the two pins stay connected counts as the hold time.

> Note: The FLASH button on my board did not work, so I used an external button (jumper wire) between IO0 and GND.

- If the two pins are connected while the board powers on or resets, the firmware does not start. Disconnect them and press RST again.
- Never connect IO0 to the 3V3 or 5V0 pin.

Real board photos (source: [Makerfabs](https://github.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000))

| Front: FLASH and RST buttons beside USB | Back: pin names on the 12-pin row (5V0, **GND**, IO3, IO1, **IO0** …) |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000/main/md_pic/main.jpg" alt="Board front" width="360"> | <img src="https://wikiadmin.makerfabs.com/api/uploads/images/eca023b124ac4d67bbb85024c03e8287.png" alt="Board back" width="360"> |

## Folders

| Folder | Contents |
| --- | --- |
| `firmware/` | ESP32 board firmware (PlatformIO) |
| `android/` | Android app |
| `smartthings-edge/` | SmartThings Edge driver |
| `protocol/` | Message format shared by the board, app, and driver |
| `tools/` | Code generation and check tools |

## Cautions

- Everything built from this repository is a **test build**. Production security such as Secure Boot is not enabled.
- The kit's `private/` folder holds the board's private keys. Do not share it or commit it to Git.
- Distance values are for convenience only. Do not use them to control safety-critical devices such as door locks.

## License

[MIT](LICENSE).

Third-party references:

- The [Makerfabs DW3000 library](https://github.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000) (Apache-2.0) is downloaded during the build. It is not included here.
- FiRa STS derivation and DW3000 register order were cross-checked against Qorvo's public Linux UWB code (GPLv2). No code was copied.
- Android tests were cross-checked with [sasodoma/uwb-ranging](https://github.com/sasodoma/uwb-ranging). The diagnostic flow referenced `chronoshift/dw3000-samsung-fira-interop` (Apache-2.0).
- The Android app uses AndroidX and Material Components (Apache-2.0).
