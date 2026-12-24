# RangeLink

[English](README.md) | **한국어**

Android 휴대폰과 보드 사이의 거리를 UWB로 재서 SmartThings에 보여 주는 프로젝트입니다.
SmartThings 루틴으로 "휴대폰이 1m 안에 오면 조명 켜기" 같은 자동화를 만들 수 있습니다.

```text
Android 앱 ──(Bluetooth + UWB)──▶ ESP32 + DW3000 보드 ──(Wi-Fi)──▶ SmartThings Hub
                                                                └─ 휴대폰별 거리(cm)·측정상태
```

## 준비물

| 항목 | 내용 |
| --- | --- |
| 보드 | Makerfabs ESP32 UWB DW3000 (ESP32-WROVER, 16MB Flash, PSRAM) |
| 컴퓨터 | macOS |
| 휴대폰 | Android 12 이상, UWB 지원 모델 (예: Galaxy S25 Ultra) |
| SmartThings | Edge 드라이버를 지원하는 SmartThings Hub, Samsung 계정 |
| 네트워크 | 2.4GHz Wi-Fi. 보드와 Hub가 같은 공유기에 연결 |
| 케이블 | 데이터 전송이 되는 USB 케이블 (보드용, 휴대폰용) |

## 설치 순서

아래 순서대로 진행합니다.

1. [펌웨어 빌드와 보드 설치](docs/1-firmware.ko.md): 앱 APK도 이때 함께 만들어집니다.
2. [SmartThings 드라이버 설치와 보드 등록](docs/2-smartthings.ko.md)
3. [Android 앱 설치와 휴대폰 연동](docs/3-android.ko.md)

세 단계는 모두 1단계에서 만든 **같은 키트**를 사용합니다. 키트가 다르면 보드, 앱, 드라이버가 서로를 인증하지 못합니다.

## 보드 FLASH 버튼

USB 커넥터 옆에 **FLASH**라고 적힌 버튼입니다. 반대쪽 **RST**는 재부팅 버튼입니다.

![FLASH 버튼과 IO0, GND 핀 위치](docs/images/flash-button.ko.svg)

버튼을 누르고 있다가 **손을 뗄 때** 동작합니다.

| 누른 시간 | 동작 |
| --- | --- |
| 3초 ~ 7초 | 휴대폰 연동 허용 (2분) |
| 7초 ~ 12초 | SmartThings 등록 허용 (2분) |
| 12초 이상 | Wi-Fi 설정 모드 (`RL-SETUP-…` Wi-Fi가 켜짐) |

버튼이 동작하지 않거나 케이스 때문에 누르기 어려우면 12핀 줄(J2)의 **IO0**과 **GND**를 외부 버튼이나 점퍼선으로 연결합니다.
두 핀을 연결한 시간이 버튼을 누른 시간이 됩니다.

> 참고: 제 보드는 FLASH 버튼이 동작하지 않아 IO0과 GND에 외부 버튼(점퍼선)을 연결해서 사용했습니다.

- 전원을 켜거나 RST를 누를 때 두 핀이 연결되어 있으면 펌웨어가 실행되지 않습니다. 연결을 풀고 RST를 다시 누릅니다.
- IO0을 3V3이나 5V0 핀에 연결하지 마세요.

실제 보드 사진 (출처: [Makerfabs](https://github.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000))

| 앞면: USB 양옆의 FLASH, RST 버튼 | 뒷면: 12핀 줄의 핀 이름 (5V0, **GND**, IO3, IO1, **IO0** …) |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000/main/md_pic/main.jpg" alt="보드 앞면" width="360"> | <img src="https://wikiadmin.makerfabs.com/api/uploads/images/eca023b124ac4d67bbb85024c03e8287.png" alt="보드 뒷면" width="360"> |

## 폴더 구조

| 폴더 | 내용 |
| --- | --- |
| `firmware/` | ESP32 보드 펌웨어 (PlatformIO) |
| `android/` | Android 앱 |
| `smartthings-edge/` | SmartThings Edge 드라이버 |
| `protocol/` | 보드, 앱, 드라이버가 함께 쓰는 통신 규격 |
| `tools/` | 코드 생성과 검사 도구 |

## 주의

- 이 저장소에서 만드는 결과물은 **시험용 빌드**입니다. Secure Boot 같은 출하용 보안은 적용되지 않습니다.
- 키트의 `private/` 폴더에는 보드 개인키가 들어 있습니다. 다른 사람과 공유하거나 Git에 올리지 마세요.
- 거리 값은 참고용입니다. 도어락처럼 안전이 중요한 장치를 제어하는 데 쓰지 마세요.

## 라이선스

[MIT](LICENSE).

참고한 외부 자료:

- [Makerfabs DW3000 라이브러리](https://github.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000)(Apache-2.0)는 빌드할 때 내려받습니다. 이 저장소에는 들어 있지 않습니다.
- FiRa STS 계산과 DW3000 레지스터 순서는 Qorvo의 공개 Linux UWB 코드(GPLv2)와 대조했습니다. 코드를 복사하지 않았습니다.
- Android 테스트는 [sasodoma/uwb-ranging](https://github.com/sasodoma/uwb-ranging)과 대조했습니다. 진단 흐름은 `chronoshift/dw3000-samsung-fira-interop`(Apache-2.0)을 참고했습니다.
- Android 앱은 AndroidX와 Material Components(Apache-2.0)를 사용합니다.
