# 1. 펌웨어 빌드와 보드 설치

[English](1-firmware.md) | **한국어**

macOS 기준입니다. 명령은 **터미널** 앱에 블록 단위로 붙여 넣어 실행합니다.
오류가 나면 다음 단계로 넘어가지 말고 맨 아래 [문제 해결](#문제-해결)을 확인합니다.

## 1-1. 프로그램 설치 (처음 한 번)

1. [Homebrew](https://brew.sh) 첫 화면의 설치 명령을 터미널에서 실행합니다.
2. 필요한 프로그램을 설치합니다.

   ```bash
   xcode-select --install
   brew install python@3.13
   brew install --cask temurin@25 android-studio
   ```

   `xcode-select`가 "already installed"라고 하면 그대로 진행합니다. Mac 비밀번호를 물으면 입력합니다.
   Python은 꼭 **3.13**을 사용합니다. 더 최신 버전은 ESP32 빌드 도구가 지원하지 않습니다.
3. Android Studio를 실행하고 처음 설정을 **Standard**로 끝냅니다.
4. **More Actions → SDK Manager**에서 다음을 체크하고 **Apply**를 누릅니다.
   - **SDK Platforms**: API Level **37**
   - **SDK Tools**: **Android SDK Platform-Tools**

> 빌드 스크립트가 보드 펌웨어와 Android 앱을 함께 만들기 때문에 Android Studio도 필요합니다.

## 1-2. 소스 받기 (처음 한 번)

GitHub 저장소 페이지의 **Code** 버튼에서 주소를 복사해 `저장소주소` 자리에 넣습니다.

```bash
cd ~
git clone 저장소주소 rangelink
cd ~/rangelink
python3.13 -m venv .venv
.venv/bin/python -m pip install -r tools/requirements.txt
```

## 1-3. 터미널 준비 (터미널을 열 때마다)

```bash
cd ~/rangelink
source .venv/bin/activate
export JAVA_HOME="$(/usr/libexec/java_home -v 25)"
export ANDROID_HOME="$HOME/Library/Android/sdk"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$PATH"
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt 2>/dev/null)"
```

마지막 줄은 1-4에서 키트를 만든 뒤부터 사용됩니다.

## 1-4. 키트 만들기 (처음 한 번)

키트는 보드 인증서와 키를 모은 폴더입니다. 보드, 앱, 드라이버가 모두 이 키트를 사용합니다.

```bash
mkdir -p -m 700 ~/RangeLinkPrivate
python firmware/scripts/prepare_integration_kit.py create \
  --output-root ~/RangeLinkPrivate/kits --acknowledge-test-only \
  | sed -n 's/^Kit: //p' > ~/RangeLinkPrivate/kit-path.txt
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt)"
ls "$KIT"
```

`generated  integration-kit.json  private  public`이 보이면 성공입니다.

> 이 명령은 **한 번만** 실행합니다. 키트를 다시 만들면 펌웨어, 앱, 드라이버를 모두 다시 설치해야 합니다.
> `~/RangeLinkPrivate` 폴더는 지우지 말고 잘 보관하세요.

## 1-5. 빌드

```bash
./firmware/scripts/build_integration.sh "$KIT"
```

처음에는 도구를 내려받느라 10분 이상 걸릴 수 있습니다.
마지막에 `RangeLink integration build: PASS`가 나오면 성공입니다.

| 결과물 | 위치 |
| --- | --- |
| 펌웨어 | `firmware/.pio/build/rangelink_integration/firmware.bin` |
| Android 앱 | `android/app/build/outputs/apk/integration/debug/app-integration-debug.apk` |

## 1-6. 보드에 설치

1. 보드를 USB로 연결합니다. 시리얼 모니터 프로그램이 열려 있으면 닫습니다.
2. 보드 포트를 확인합니다.

   ```bash
   ls /dev/cu.usbserial-*
   ```

3. 나온 이름으로 `BOARD_PORT`를 정하고, 보드 내용을 백업합니다. 백업은 몇 분 걸립니다.

   ```bash
   BOARD_PORT=/dev/cu.usbserial-0001   # 위에서 나온 이름으로 바꾸기
   mkdir -p ~/RangeLinkPrivate/backups
   BACKUP="$HOME/RangeLinkPrivate/backups/board-$(date +%Y%m%d-%H%M%S).bin"
   ./firmware/scripts/backup_lab_board.sh "$BACKUP" "$BOARD_PORT"
   ```

4. 펌웨어를 설치합니다. 빌드를 한 번 더 한 뒤 보드에 씁니다.

   ```bash
   ./firmware/scripts/upload_integration.sh --kit "$KIT" --backup "$BACKUP" "$BOARD_PORT"
   ```

`Integration firmware and disposable NVS uploaded.`가 나오면 완료입니다.

다음: [2. SmartThings 드라이버 설치와 보드 등록](2-smartthings.ko.md)

## 펌웨어만 업데이트하기

소스를 고친 뒤 Wi-Fi, SmartThings 등록, 휴대폰 등록을 **유지한 채** 펌웨어만 바꿀 때 사용합니다.
1-6의 설치를 마친 보드에만 사용합니다. `BOARD_PORT`는 1-6처럼 정합니다.

```bash
./firmware/scripts/build_integration.sh "$KIT"
firmware/.integration-pio/penv/bin/python \
  firmware/.integration-pio/packages/tool-esptoolpy/esptool.py \
  --chip esp32 --port "$BOARD_PORT" --baud 115200 \
  write-flash 0x30000 firmware/.pio/build/rangelink_integration/firmware.bin
```

## 문제 해결

| 증상 | 해결 |
| --- | --- |
| `Python version must be 3.10 … 3.14` | `rm -rf .venv firmware/.integration-pio` 실행 후 1-2의 `python3.13` 명령부터 다시 실행 |
| `Run the repository Python environment setup first.` | 1-2의 `venv`, `pip` 명령 다시 실행 |
| Java 또는 SDK 오류 | 1-1의 SDK 설치 확인 후 1-3 다시 실행 |
| `integration output root must be … mode 700` | `chmod 700 ~/RangeLinkPrivate/kits` 실행 후 다시 시도 |
| 포트가 보이지 않음 | 데이터 전송용 USB 케이블로 바꾸고 다른 USB 포트에 연결 |
| `Connecting...`에서 멈춤 | 보드의 [FLASH 버튼](../README.ko.md#보드-flash-버튼)을 누른 채로(또는 IO0과 GND를 연결한 채로) 다시 실행하고, 연결되면 손을 뗌 |
| 반복 재부팅, PSRAM 오류 | ESP32-WROVER(16MB, PSRAM) 보드인지 확인 |
