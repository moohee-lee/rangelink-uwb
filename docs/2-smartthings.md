# 2. Install the SmartThings driver and add the board

**English** | [한국어](2-smartthings.ko.md)

Do this after [step 1](1-firmware.md). You need a SmartThings Hub and the Samsung account the Hub belongs to.

## 2-1. Install programs (once)

```bash
brew install node openssl@3 smartthingscommunity/smartthings/smartthings
cd ~/rangelink
npm ci --prefix smartthings-edge
```

## 2-2. Prepare the terminal (every new terminal)

```bash
cd ~/rangelink
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
KIT="$(cat ~/RangeLinkPrivate/kit-path.txt)"
```

## 2-3. Find your namespace (once)

A namespace is a developer name given to each SmartThings account.

```bash
smartthings capabilities:namespaces
```

When a browser opens, sign in with the Samsung account that owns the Hub.
Save the name shown in the list (for example `happy12345`).

```bash
echo "happy12345" > ~/RangeLinkPrivate/st-namespace.txt   # replace with your namespace
```

If the list is empty, run the command below once. If it prints the ID `happy12345.pairingStatus`, your namespace is `happy12345`.

```bash
smartthings capabilities:create --input smartthings-edge/capabilities/pairingStatus/definition.json
```

## 2-4. Build the driver

```bash
ST_NAMESPACE="$(cat ~/RangeLinkPrivate/st-namespace.txt)"
python3 smartthings-edge/scripts/prepare_driver.py \
  --namespace "$ST_NAMESPACE" --ca-cert "$KIT/public/product-root-ca.pem" \
  --integration-test-only --output smartthings-edge/build-integration
```

Success if you see `SmartThings Edge package validation passed`.

## 2-5. Register capabilities (once)

This registers the features the driver uses, such as distance and status, to your account. It takes 1–2 minutes.

```bash
./smartthings-edge/scripts/register_capabilities.sh "$ST_NAMESPACE" smartthings-edge/build-integration
```

Success if you see `RangeLink capabilities: PASS`.
If you get `Command is not found`, wait 1 minute and run the same command again.

## 2-6. Create a channel and connect the Hub (once)

A channel is how a driver is delivered to your Hub.

```bash
smartthings edge:channels:create
smartthings edge:channels:enroll
```

- First command: enter `RangeLink` as the name, any description, and `https://example.com` as the terms URL.
- Second command: pick the channel you just made and your Hub.

## 2-7. Install the driver

```bash
smartthings edge:drivers:package smartthings-edge/build-integration/driver --install
```

When asked for a channel and Hub, pick the ones from 2-6. After 1–2 minutes, check with:

```bash
smartthings edge:drivers:installed
```

Pick your Hub. The install is done when `RangeLink Integration TEST ONLY` is in the list.

## 2-8. Set up the board's Wi-Fi (once)

1. Hold the board's **FLASH button for 12 seconds or more**, then release. ([Button location](../README.md#board-flash-button))
2. On your phone, connect to the `RL-SETUP-…` Wi-Fi. It has no password. Stay connected even if it says "No internet".
3. On the page that opens, enter your home **2.4 GHz Wi-Fi** name and password, then press **Apply**.
   If the page does not open, go to `http://192.168.4.1` in a browser.
4. After it saves, switch your phone back to your home Wi-Fi. About 10 seconds later, the board waits **2 minutes** for SmartThings registration.

## 2-9. Add the board to SmartThings (once)

1. In the SmartThings app, tap **Add device (+) → Scan nearby**.
2. Add **RangeLink Integration Bridge** when it appears. No code is needed.
   If it does not appear within 2 minutes, hold the FLASH button for **7–12 seconds**, release, and scan again.
3. On the new Bridge, open **⋮ → Settings → Phone registration password** and set a password of 8 or more characters.
   You will use this password to link your phone in [step 3](3-android.md).

Next: [3. Install the Android app and link your phone](3-android.md)

## Update the driver

After changing the source, run 2-2 → 2-4 → 2-7.
If you changed files in `smartthings-edge/capabilities/`, also run 2-5.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `SmartThings build dependency missing` | Run the `npm ci` command in 2-1 again |
| `namespace must be the account-owned value` | Check the namespace you saved in 2-3 |
| Board does not appear in scan | Check that the board and Hub use the same router. Do not use guest Wi-Fi. Hold FLASH 7–12 s and scan again |
| Bridge is offline | Check the board's power and Wi-Fi. If you changed Wi-Fi, repeat 2-8 |
| Screen looks outdated | Close and reopen the device screen, then restart the SmartThings app |
