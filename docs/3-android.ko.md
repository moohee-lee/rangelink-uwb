# 3. Android 앱 설치와 휴대폰 연동

[English](3-android.md) | **한국어**

[1단계](1-firmware.ko.md)와 [2단계](2-smartthings.ko.md)를 마친 뒤 진행합니다.
Android 12 이상, UWB를 지원하는 휴대폰이 필요합니다.

## 3-1. 앱 준비

1단계 빌드에서 앱이 이미 만들어졌습니다.

```text
android/app/build/outputs/apk/integration/debug/app-integration-debug.apk
```

앱만 다시 빌드하려면 [1-3 터미널 준비](1-firmware.ko.md#1-3-터미널-준비-터미널을-열-때마다)를 실행한 뒤 아래를 실행합니다.

```bash
TRUST="$KIT/public/android-trust.properties"
(cd android && ./gradlew assembleIntegrationDebug \
  -PRANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64="$(sed -n 's/^RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64=//p' "$TRUST")" \
  -PRANGELINK_PRODUCT_CA_DER_BASE64="$(sed -n 's/^RANGELINK_PRODUCT_CA_DER_BASE64=//p' "$TRUST")")
```

`BUILD SUCCESSFUL`이 나오면 성공입니다.

## 3-2. 휴대폰에 설치

1. 휴대폰에서 **설정 → 휴대전화 정보 → 소프트웨어 정보 → 빌드번호**를 7번 누릅니다. 개발자 옵션이 켜집니다.
2. **설정 → 개발자 옵션 → USB 디버깅**을 켭니다.
3. 휴대폰을 USB로 연결하고, 휴대폰에 뜨는 **USB 디버깅 허용**을 누릅니다.
4. 터미널에서 설치합니다. ([1-3 터미널 준비](1-firmware.ko.md#1-3-터미널-준비-터미널을-열-때마다)를 먼저 실행)

   ```bash
   adb devices
   adb install -r android/app/build/outputs/apk/integration/debug/app-integration-debug.apk
   ```

`adb devices` 목록에 `device`가 보이고, 설치 결과에 `Success`가 나오면 완료입니다.
휴대폰에 **RangeLink 통합시험** 앱이 생깁니다.

## 3-3. 휴대폰 연동

[2-9](2-smartthings.ko.md#2-9-smartthings에-보드-추가-처음-한-번)에서 Phone registration password를 정해 두어야 합니다.

1. 휴대폰의 **Bluetooth**와 **UWB**를 켭니다. (삼성: 설정 → 연결 → UWB)
2. 보드의 **FLASH 버튼을 3초** 누른 뒤 손을 뗍니다. 2분 동안 연동할 수 있습니다. ([버튼 위치](../README.ko.md#보드-flash-버튼))
3. **RangeLink 통합시험** 앱을 열고 요청하는 권한을 모두 허용합니다.
4. 기기 선택 창에서 보드를 고릅니다.
5. **휴대전화 별칭**과 **Phone registration password**를 입력하고 **연동하기**를 누릅니다.
6. 거리 상태 화면으로 넘어가면 완료입니다. 처음에는 1분 정도 걸릴 수 있습니다.
7. 앱이 배터리 설정을 안내하면 **제한 없음**으로 바꿉니다. 화면이 꺼져도 연결이 유지됩니다.

SmartThings 앱에 **휴대폰 별칭과 같은 이름의 기기**가 자동으로 생기고 거리(cm)와 측정상태가 표시됩니다.
보드 1대에 휴대폰을 최대 8대 등록할 수 있습니다.

## 3-4. 루틴 예시

"휴대폰이 1m 안에 있으면 조명 켜기"

1. SmartThings → **루틴 → 추가 → 조건: 기기 상태**에서 휴대폰 기기를 고릅니다.
2. **거리 100 이하**를 추가합니다. 단위는 cm입니다.
3. 같은 기기의 **측정상태 = 측정중**을 추가하고 **모든 조건 충족**을 고릅니다.
4. 실행할 동작을 추가하고 저장합니다.

## 연동 해제

SmartThings 앱에서 해당 휴대폰 기기를 삭제합니다. 보드의 등록도 함께 해제됩니다.

## 문제 해결

| 증상 | 해결 |
| --- | --- |
| `adb: command not found` | [1-3 터미널 준비](1-firmware.ko.md#1-3-터미널-준비-터미널을-열-때마다) 실행 |
| `unauthorized` | 휴대폰에서 USB 디버깅 허용 |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | 다른 컴퓨터에서 만든 앱이 설치되어 있음. 앱을 삭제하고 다시 설치한 뒤 다시 연동 |
| 보드를 찾지 못함 | Bluetooth와 권한 확인. 이미 휴대폰 2대가 연결 중이면 1대의 연결 종료 |
| 보드 인증 실패 | 앱과 보드가 같은 키트로 빌드되었는지 확인 |
| 비밀번호 오류 | SmartThings에 설정한 비밀번호 확인. 계속 실패하면 5분 뒤 다시 시도 |
| 등록 시간 만료 | FLASH 3초 후 **다시 시도** |
| 거리가 멈춤 | UWB와 앱 권한 확인 후 앱 다시 열기 |
