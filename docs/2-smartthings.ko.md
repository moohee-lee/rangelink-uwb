# 2. SmartThings 드라이버 설치와 보드 등록

[English](2-smartthings.md) | **한국어**

[1단계](1-firmware.ko.md)를 마친 뒤 진행합니다. SmartThings Hub와 Hub에 연결된 Samsung 계정이 필요합니다.

## 2-1. 프로그램 설치 (처음 한 번)

```bash
brew install node openssl@3 smartthingscommunity/smartthings/smartthings
cd ~/rangelink
npm ci --prefix smartthings-edge
```

## 2-2. 터미널 준비 (터미널을 열 때마다)

```bash
cd ~/rangelink
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt)"
```

## 2-3. namespace 확인 (처음 한 번)

namespace는 SmartThings 계정마다 주어지는 개발자용 이름입니다.

```bash
smartthings capabilities:namespaces
```

브라우저가 열리면 Hub에 연결된 Samsung 계정으로 로그인합니다.
목록에 나온 이름(예: `happy12345`)을 저장합니다.

```bash
echo "happy12345" > ~/RangeLinkPrivate/st-namespace.txt   # 내 namespace로 바꾸기
```

목록이 비어 있으면 아래를 한 번 실행합니다. 출력된 ID가 `happy12345.pairingStatus`라면 namespace는 `happy12345`입니다.

```bash
smartthings capabilities:create --input smartthings-edge/capabilities/pairingStatus/definition.json
```

## 2-4. 드라이버 만들기

```bash
ST_NAMESPACE="$(cat ~/RangeLinkPrivate/st-namespace.txt)"
python3 smartthings-edge/scripts/prepare_driver.py \
  --namespace "$ST_NAMESPACE" --ca-cert "$KIT/public/product-root-ca.pem" \
  --integration-test-only --output smartthings-edge/build-integration
```

`SmartThings Edge package validation passed`가 나오면 성공입니다.

## 2-5. 기능(capability) 등록 (처음 한 번)

드라이버가 쓰는 거리, 측정상태 같은 기능을 계정에 등록합니다. 1~2분 걸립니다.

```bash
./smartthings-edge/scripts/register_capabilities.sh "$ST_NAMESPACE" smartthings-edge/build-integration
```

`RangeLink capabilities: PASS`가 나오면 성공입니다.
`Command is not found` 오류가 나면 1분 뒤 같은 명령을 다시 실행합니다.

## 2-6. 채널 만들기와 Hub 연결 (처음 한 번)

채널은 드라이버를 Hub로 보내는 통로입니다.

```bash
smartthings edge:channels:create
smartthings edge:channels:enroll
```

- 첫 명령: 이름은 `RangeLink`, 설명은 자유롭게, 약관 URL은 `https://example.com`을 입력합니다.
- 두 번째 명령: 방금 만든 채널과 내 Hub를 고릅니다.

## 2-7. 드라이버 설치

```bash
smartthings edge:drivers:package smartthings-edge/build-integration/driver --install
```

채널과 Hub를 물으면 2-6에서 고른 것을 선택합니다. 1~2분 뒤 아래 명령으로 확인합니다.

```bash
smartthings edge:drivers:installed
```

Hub를 고른 뒤 목록에 `RangeLink Integration TEST ONLY`가 보이면 설치 완료입니다.

## 2-8. 보드 Wi-Fi 설정 (처음 한 번)

1. 보드의 **FLASH 버튼을 12초 이상** 누른 뒤 손을 뗍니다. ([버튼 위치](../README.ko.md#보드-flash-버튼))
2. 휴대폰 Wi-Fi 목록에서 `RL-SETUP-…`에 연결합니다. 비밀번호는 없습니다. "인터넷 없음" 안내가 나와도 연결을 유지합니다.
3. 열린 설정 화면에서 집 **2.4GHz Wi-Fi** 이름과 비밀번호를 넣고 **Apply**를 누릅니다.
   화면이 열리지 않으면 브라우저에서 `http://192.168.4.1`을 엽니다.
4. 저장되면 휴대폰을 집 Wi-Fi로 되돌립니다. 약 10초 뒤 보드가 **2분 동안** SmartThings 등록을 기다립니다.

## 2-9. SmartThings에 보드 추가 (처음 한 번)

1. SmartThings 앱에서 **기기 추가(+) → 주변 검색**을 누릅니다.
2. **RangeLink Integration Bridge**가 나타나면 추가합니다. 코드 입력은 필요 없습니다.
   2분이 지나 보이지 않으면 보드의 FLASH 버튼을 **7초~12초** 누르고 뗀 뒤 다시 검색합니다.
3. 추가된 Bridge에서 **⋮ → 설정 → Phone registration password**에 8자 이상의 비밀번호를 정합니다.
   이 비밀번호는 [3단계](3-android.ko.md)에서 휴대폰을 연동할 때 사용합니다.

다음: [3. Android 앱 설치와 휴대폰 연동](3-android.ko.md)

## 드라이버 업데이트하기

소스를 고친 뒤에는 2-2 → 2-4 → 2-7 순서로 실행합니다.
`smartthings-edge/capabilities/` 안의 파일을 고쳤다면 2-5도 함께 실행합니다.

## 문제 해결

| 증상 | 해결 |
| --- | --- |
| `SmartThings build dependency missing` | 2-1의 `npm ci` 명령 다시 실행 |
| `namespace must be the account-owned value` | 2-3의 namespace 저장 다시 확인 |
| 주변 검색에 보드가 안 보임 | 보드와 Hub가 같은 공유기인지 확인. 게스트 Wi-Fi는 사용하지 않음. FLASH 7초~12초 후 다시 검색 |
| Bridge가 오프라인 | 보드 전원과 Wi-Fi 확인. Wi-Fi를 바꿨다면 2-8 다시 진행 |
| 화면이 예전 모습 그대로 | 기기 화면을 닫았다 다시 열고 SmartThings 앱 재시작 |
