#include <Arduino.h>
#include <BLE2902.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <SPI.h>
#include <dw3000.h>

#include "FiraCrypto.h"

extern SPISettings _fastSPI;
extern dwt_txconfig_t txconfig_options;

namespace {
constexpr int kPinReset = 27;
constexpr int kPinIrq = 34;
constexpr int kPinChipSelect = 4;
constexpr uint16_t kTxAntennaDelay = 16385;
constexpr uint16_t kRxAntennaDelay = 16385;
constexpr uint8_t kProtocolVersion = 1;
constexpr uint8_t kBoardAddress[2] = {0x02, 0x00};
constexpr uint16_t kPanId = 0xDECA;
constexpr uint8_t kMaxSlotCandidate = 7;
constexpr uint8_t kVUpperVariantCount = 8;
constexpr uint8_t kRimSlot = 1;
constexpr uint8_t kRrmSlot = 2;
constexpr uint8_t kRfmSlot = 3;
constexpr uint8_t kMeasurementReportSlot = 4;
constexpr uint8_t kResultReportSlot = 5;
constexpr size_t kSessionPacketLength = 21;
constexpr size_t kTelemetryPacketLength = 20;
constexpr size_t kFiraMacHeaderLength = 28;
constexpr size_t kFiraMicLength = 8;
constexpr size_t kMaxMacFrameLength = 127;

static_assert(kRrmSlot == kRimSlot + 1, "RRM must immediately follow RIM");
static_assert(kRfmSlot == kRrmSlot + 1, "RFM must immediately follow RRM");
static_assert(
    kMeasurementReportSlot == kRfmSlot + 1,
    "MRM must immediately follow RFM"
);
static_assert(
    kResultReportSlot == kMeasurementReportSlot + 1,
    "RRRM must immediately follow MRM"
);

constexpr char kServiceUuid[] = "7a0a0001-7e6d-4f42-9a39-54b83f134001";
constexpr char kBoardInfoUuid[] = "7a0a0002-7e6d-4f42-9a39-54b83f134001";
constexpr char kSessionUuid[] = "7a0a0003-7e6d-4f42-9a39-54b83f134001";
constexpr char kCommandUuid[] = "7a0a0004-7e6d-4f42-9a39-54b83f134001";
constexpr char kTelemetryUuid[] = "7a0a0005-7e6d-4f42-9a39-54b83f134001";

enum class RangingState : uint8_t {
    Idle = 0,
    Configured = 1,
    WaitRim = 2,
    WaitFinal = 3,
    WaitMeasurementReport = 4,
    Error = 5,
};

struct SessionConfig {
    uint32_t sessionId;
    uint8_t phoneAddress[2];
    uint8_t boardAddress[2];
    uint8_t channel;
    uint8_t preambleIndex;
    uint8_t keyInfo[8];
    uint16_t slotDurationRstu;
};

struct Diagnostics {
    uint32_t rimCount = 0;
    uint32_t responseCount = 0;
    uint32_t finalCount = 0;
    uint32_t measurementReportCount = 0;
    uint32_t resultReportCount = 0;
    uint32_t macDecryptErrorCount = 0;
    uint32_t cperrCount = 0;
    uint32_t timeoutCount = 0;
    int8_t lastStsQuality = -128;
    bool lastCperr = false;
    int32_t lastTofRctu = 0;
    int32_t lastDistanceMm = -1;
};

struct MeasurementReport {
    uint32_t phyStsIndex;
    uint16_t nextRoundIndex;
    uint32_t remoteRoundTripRctu;
    uint32_t remoteReplyRctu;
    bool hoppingMode;
};

portMUX_TYPE pendingMux = portMUX_INITIALIZER_UNLOCKED;
SessionConfig pendingSession = {};
volatile bool hasPendingSession = false;
volatile int pendingCommand = -1;

SessionConfig activeSession = {};
FiraStsMaterial stsMaterial = {};
Diagnostics diagnostics;
RangingState state = RangingState::Idle;
bool dwReady = false;
bool sessionConfigured = false;
bool kdfSelfTestPassed = false;
bool slotLocked = false;
bool registerReadbackPending = false;
bool stsKeyLoaded = false;
uint8_t rimSlotCandidate = 1;
uint8_t vUpperVariantCandidate = 0;
uint8_t cperrFramesOnCandidate = 0;
uint8_t consecutiveFinalFailures = 0;
uint32_t finalWaitStartedMs = 0;
uint32_t measurementWaitStartedMs = 0;
uint32_t replyDelayUs = 2000;
uint64_t rimRxTimestamp = 0;
uint64_t responseTxTimestamp = 0;
uint64_t finalRxTimestamp = 0;
uint64_t measurementRxTimestamp = 0;
int32_t lastRrmLeadCoarse = 0;
int32_t lastResultReportLeadCoarse = 0;
int lastRrmStartResult = DWT_ERROR;
int lastResultReportStartResult = DWT_ERROR;
bool lastRrmTxCompleted = false;
bool lastResultReportTxCompleted = false;

BLECharacteristic *boardInfoCharacteristic = nullptr;
BLECharacteristic *telemetryCharacteristic = nullptr;
BLEServer *bleServer = nullptr;
bool bleServiceStarted = false;

dwt_config_t radioConfig = {
    5,
    DWT_PLEN_64,
    DWT_PAC8,
    10,
    10,
    DWT_SFD_IEEE_4Z,
    DWT_BR_6M8,
    DWT_PHRMODE_STD,
    DWT_PHRRATE_STD,
    (64 + 1 + 8 - 8),
    DWT_STS_MODE_ND,
    DWT_STS_LEN_64,
    DWT_PDOA_M0,
};

uint16_t readBe16(const uint8_t *value) {
    return static_cast<uint16_t>((static_cast<uint16_t>(value[0]) << 8) | value[1]);
}

uint32_t readBe32(const uint8_t *value) {
    return (static_cast<uint32_t>(value[0]) << 24) |
           (static_cast<uint32_t>(value[1]) << 16) |
           (static_cast<uint32_t>(value[2]) << 8) |
           static_cast<uint32_t>(value[3]);
}

uint16_t readLe16(const uint8_t *value) {
    return static_cast<uint16_t>(value[0]) |
           (static_cast<uint16_t>(value[1]) << 8);
}

uint32_t readLe32(const uint8_t *value) {
    return static_cast<uint32_t>(value[0]) |
           (static_cast<uint32_t>(value[1]) << 8) |
           (static_cast<uint32_t>(value[2]) << 16) |
           (static_cast<uint32_t>(value[3]) << 24);
}

void putLe16(uint8_t *target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value);
    target[1] = static_cast<uint8_t>(value >> 8);
}

void putLe32(uint8_t *target, uint32_t value) {
    target[0] = static_cast<uint8_t>(value);
    target[1] = static_cast<uint8_t>(value >> 8);
    target[2] = static_cast<uint8_t>(value >> 16);
    target[3] = static_cast<uint8_t>(value >> 24);
}

void printHex(const uint8_t *value, size_t length) {
    for (size_t i = 0; i < length; ++i) Serial.printf("%02X", value[i]);
}

void updateBoardInfo() {
    if (boardInfoCharacteristic == nullptr) return;
    const uint8_t value[8] = {
        kProtocolVersion,
        2,
        kBoardAddress[0],
        kBoardAddress[1],
        0x01, // Static STS supported.
        sessionConfigured ? activeSession.channel : static_cast<uint8_t>(radioConfig.chan),
        sessionConfigured ? activeSession.preambleIndex : static_cast<uint8_t>(radioConfig.txCode),
        kProtocolVersion,
    };
    boardInfoCharacteristic->setValue(const_cast<uint8_t *>(value), sizeof(value));
}

void notifyTelemetry() {
    if (telemetryCharacteristic == nullptr) return;
    uint8_t value[kTelemetryPacketLength] = {};
    value[0] = kProtocolVersion;
    value[1] = static_cast<uint8_t>(state);
    value[2] = (diagnostics.lastCperr ? 0x01 : 0x00) |
               (slotLocked ? 0x02 : 0x00) |
               (kdfSelfTestPassed ? 0x04 : 0x00) |
               (sessionConfigured ? 0x08 : 0x00);
    value[3] = static_cast<uint8_t>(diagnostics.lastStsQuality);
    putLe32(value + 4, diagnostics.rimCount);
    putLe32(value + 8, diagnostics.responseCount);
    putLe32(value + 12, diagnostics.finalCount);
    putLe32(value + 16, static_cast<uint32_t>(diagnostics.lastDistanceMm));
    telemetryCharacteristic->setValue(value, sizeof(value));

    // BLECharacteristic::m_pService is assigned by service->start() in the
    // ESP32 Arduino BLE implementation. Calling notify() before that point
    // dereferences an uninitialized service pointer and causes LoadProhibited.
    // A notification is also unnecessary until a client is connected; the
    // characteristic value remains available for the initial GATT read.
    if (bleServiceStarted && bleServer != nullptr && bleServer->getConnectedCount() > 0) {
        telemetryCharacteristic->notify();
    }
}

void resetDiagnostics() {
    diagnostics = Diagnostics{};
    consecutiveFinalFailures = 0;
    notifyTelemetry();
}

class ServerCallbacks final : public BLEServerCallbacks {
    void onConnect(BLEServer *) override {
        Serial.println("[BLE] Android connected");
    }

    void onDisconnect(BLEServer *) override {
        Serial.println("[BLE] Android disconnected; advertising restarted");
        BLEDevice::startAdvertising();
    }
};

class SessionCallbacks final : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic *characteristic) override {
        const std::string value = characteristic->getValue();
        if (value.size() != kSessionPacketLength ||
            static_cast<uint8_t>(value[0]) != kProtocolVersion) {
            Serial.printf("[BLE] Rejected session packet, length=%u\n", static_cast<unsigned>(value.size()));
            return;
        }
        const auto *bytes = reinterpret_cast<const uint8_t *>(value.data());
        SessionConfig parsed = {};
        parsed.sessionId = readBe32(bytes + 1);
        memcpy(parsed.phoneAddress, bytes + 5, 2);
        memcpy(parsed.boardAddress, bytes + 7, 2);
        parsed.channel = bytes[9];
        parsed.preambleIndex = bytes[10];
        memcpy(parsed.keyInfo, bytes + 11, 8);
        parsed.slotDurationRstu = readBe16(bytes + 19);

        portENTER_CRITICAL(&pendingMux);
        pendingSession = parsed;
        hasPendingSession = true;
        portEXIT_CRITICAL(&pendingMux);
    }
};

class CommandCallbacks final : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic *characteristic) override {
        const std::string value = characteristic->getValue();
        if (value.empty()) return;
        portENTER_CRITICAL(&pendingMux);
        pendingCommand = static_cast<uint8_t>(value[0]);
        portEXIT_CRITICAL(&pendingMux);
    }
};

void setupBle() {
    BLEDevice::init("DW3000-UWB-MVP");
    bleServer = BLEDevice::createServer();
    bleServer->setCallbacks(new ServerCallbacks());
    BLEService *service = bleServer->createService(kServiceUuid);

    boardInfoCharacteristic = service->createCharacteristic(
        kBoardInfoUuid,
        BLECharacteristic::PROPERTY_READ
    );
    BLECharacteristic *sessionCharacteristic = service->createCharacteristic(
        kSessionUuid,
        BLECharacteristic::PROPERTY_WRITE
    );
    BLECharacteristic *commandCharacteristic = service->createCharacteristic(
        kCommandUuid,
        BLECharacteristic::PROPERTY_WRITE
    );
    telemetryCharacteristic = service->createCharacteristic(
        kTelemetryUuid,
        BLECharacteristic::PROPERTY_READ | BLECharacteristic::PROPERTY_NOTIFY
    );
    telemetryCharacteristic->addDescriptor(new BLE2902());
    sessionCharacteristic->setCallbacks(new SessionCallbacks());
    commandCharacteristic->setCallbacks(new CommandCallbacks());

    updateBoardInfo();
    notifyTelemetry();
    service->start();
    bleServiceStarted = true;

    BLEAdvertising *advertising = BLEDevice::getAdvertising();
    advertising->addServiceUUID(kServiceUuid);
    advertising->setScanResponse(true);
    advertising->start();
    Serial.println("[BLE] Advertising as DW3000-UWB-MVP");
}

bool initializeDw3000() {
    _fastSPI = SPISettings(7000000L, MSBFIRST, SPI_MODE0);
    spiBegin(kPinIrq, kPinReset);
    spiSelect(kPinChipSelect);
    delay(5);

    dwt_softreset();
    delay(5);
    if (!dwt_checkidlerc()) {
        Serial.println("[DW] IDLE_RC failed");
        return false;
    }
    if (dwt_initialise(DWT_DW_INIT) == DWT_ERROR) {
        Serial.println("[DW] dwt_initialise failed");
        return false;
    }
    if (dwt_configure(&radioConfig) == DWT_ERROR) {
        Serial.println("[DW] initial PHY configuration failed");
        return false;
    }

    dwt_configuretxrf(&txconfig_options);
    dwt_setrxantennadelay(kRxAntennaDelay);
    dwt_settxantennadelay(kTxAntennaDelay);
    dwt_setlnapamode(DWT_LNA_ENABLE | DWT_PA_ENABLE);
    dwt_setpanid(kPanId);
    dwt_setaddress16(static_cast<uint16_t>(kBoardAddress[0]) |
                     (static_cast<uint16_t>(kBoardAddress[1]) << 8));
    dwt_configureframefilter(DWT_FF_DISABLE, DWT_FF_DISABLE);
    dwt_configurestsmode(DWT_STS_MODE_ND);

    Serial.printf("[DW] Device ID 0x%08lX, CH%d/P%d\n",
                  static_cast<unsigned long>(dwt_readdevid()),
                  radioConfig.chan,
                  radioConfig.txCode);
    return true;
}

void bytesToDwKey(const uint8_t source[16], dwt_sts_cp_key_t &target) {
    // Qorvo's public driver accepts MSB-first bytes and reverses the two 64-bit
    // halves before writing STS_KEY0..3. Do the equivalent explicitly here.
    target.key3 = readBe32(source + 0);
    target.key2 = readBe32(source + 4);
    target.key1 = readBe32(source + 8);
    target.key0 = readBe32(source + 12);
}

void bytesToDwIv(const uint8_t source[16], dwt_sts_cp_iv_t &target) {
    target.iv3 = readBe32(source + 0);
    target.iv2 = readBe32(source + 4);
    target.iv1 = readBe32(source + 8);
    target.iv0 = readBe32(source + 12);
}

const char *vUpperVariantName(uint8_t variant) {
    static const char *const names[kVUpperVariantCount] = {
        "IV|VID",
        "IV|revVID",
        "revIV|VID",
        "revIV|revVID",
        "VID|IV",
        "revVID|IV",
        "VID|revIV",
        "revVID|revIV",
    };
    return names[variant % kVUpperVariantCount];
}

void buildVUpperVariant(const uint8_t keyInfo[8], uint8_t variant, uint8_t output[8]) {
    const uint8_t *const vendorId = keyInfo;
    const uint8_t *const staticStsIv = keyInfo + 2;
    const bool vendorFirst = (variant & 0x04U) != 0;
    const bool reverseVendor = (variant & 0x01U) != 0;
    const bool reverseIv = (variant & 0x02U) != 0;

    uint8_t *cursor = output;
    const auto copyVendor = [&]() {
        *cursor++ = vendorId[reverseVendor ? 1 : 0];
        *cursor++ = vendorId[reverseVendor ? 0 : 1];
    };
    const auto copyIv = [&]() {
        for (uint8_t i = 0; i < 6; ++i) {
            *cursor++ = staticStsIv[reverseIv ? 5 - i : i];
        }
    };

    if (vendorFirst) {
        copyVendor();
        copyIv();
    } else {
        copyIv();
        copyVendor();
    }
}

bool s25VUpperSelfTest() {
    const uint8_t androidKeyInfo[8] = {0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    const uint8_t expected[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x07};
    uint8_t actual[8] = {};
    buildVUpperVariant(androidKeyInfo, 1, actual);
    return memcmp(actual, expected, sizeof(expected)) == 0;
}

void advanceStsCandidate() {
    // Try slots in FiRa's expected order (1..7, 0), then move to the next
    // possible UCI-to-VUpper64 byte representation. One S25U ranging attempt
    // supplies enough RIM frames to cover all 8 x 8 combinations.
    if (rimSlotCandidate == 0) {
        rimSlotCandidate = 1;
        vUpperVariantCandidate =
            static_cast<uint8_t>((vUpperVariantCandidate + 1U) % kVUpperVariantCount);
    } else {
        rimSlotCandidate = static_cast<uint8_t>((rimSlotCandidate + 1U) & kMaxSlotCandidate);
    }
    cperrFramesOnCandidate = 0;
}

void loadStsForSlot(uint32_t slotIndex) {
    uint8_t ivBytes[16];
    FiraCrypto::ivForSlot(stsMaterial, slotIndex, ivBytes);
    buildVUpperVariant(activeSession.keyInfo, vUpperVariantCandidate, ivBytes);
    dwt_sts_cp_key_t key;
    dwt_sts_cp_iv_t iv;
    bytesToDwIv(ivBytes, iv);

    dwt_forcetrxoff();
    if (!stsKeyLoaded) {
        bytesToDwKey(stsMaterial.key, key);
        dwt_configurestskey(&key);
        stsKeyLoaded = true;
    }
    dwt_configurestsiv(&iv);
    dwt_configurestsloadiv();
}

void armRimReceiver() {
    if (!sessionConfigured || !dwReady) return;
    loadStsForSlot(rimSlotCandidate);
    if (registerReadbackPending) {
        registerReadbackPending = false;
        Serial.printf("[STS-REG] KEY3..0=%08lX %08lX %08lX %08lX\n",
                      static_cast<unsigned long>(dwt_read32bitreg(STS_KEY3_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_KEY2_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_KEY1_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_KEY0_ID)));
        Serial.printf("[STS-REG] IV3..0 =%08lX %08lX %08lX %08lX variant=%u(%s) slot=%u\n",
                      static_cast<unsigned long>(dwt_read32bitreg(STS_IV3_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_IV2_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_IV1_ID)),
                      static_cast<unsigned long>(dwt_read32bitreg(STS_IV0_ID)),
                      vUpperVariantCandidate,
                      vUpperVariantName(vUpperVariantCandidate),
                      rimSlotCandidate);
    }
    dwt_configurestsmode(DWT_STS_MODE_ND);
    dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
    dwt_setrxtimeout(0);
    dwt_rxenable(DWT_START_RX_IMMEDIATE);
    state = RangingState::WaitRim;
}

bool waitForIdleRc(uint32_t timeoutMs) {
    const uint32_t started = millis();
    do {
        if (dwt_checkidlerc()) return true;
        delay(1);
    } while (millis() - started < timeoutMs);
    return false;
}

void hardResetDw3000() {
    // RSTn is open-drain: assert it low, then release it by returning the GPIO
    // to input mode. Never drive the DW3000 reset pin high.
    pinMode(kPinReset, OUTPUT);
    digitalWrite(kPinReset, LOW);
    delay(2);
    pinMode(kPinReset, INPUT);
    delay(10);
}

bool configureSessionPhy() {
    // The Makerfabs driver does not reliably return an initialized DW3000 from
    // IDLE_PLL to IDLE_RC. Use a radio-only hardware reset for deterministic
    // CH5 <-> CH9 reconfiguration; BLE and the ESP32 remain running.
    dwt_forcetrxoff();
    for (uint8_t attempt = 1; attempt <= 2; ++attempt) {
        Serial.printf("[PHY] DW3000 reset/configure attempt %u for CH%d/P%d\n",
                      attempt, radioConfig.chan, radioConfig.txCode);
        hardResetDw3000();
        if (!waitForIdleRc(50)) {
            Serial.println("[PHY] IDLE_RC not reached after hardware reset");
            continue;
        }
        if (dwt_initialise(DWT_DW_INIT) == DWT_ERROR) {
            Serial.println("[PHY] dwt_initialise failed after hardware reset");
            continue;
        }
        if (dwt_configure(&radioConfig) == DWT_SUCCESS) return true;
        Serial.println("[PHY] PLL/PGF configuration failed; retrying after reset");
    }
    return false;
}

bool applySession(const SessionConfig &config) {
    if ((config.channel != 5 && config.channel != 9) ||
        config.preambleIndex == 0 ||
        config.slotDurationRstu == 0 ||
        memcmp(config.boardAddress, kBoardAddress, 2) != 0) {
        Serial.println("[SESSION] Invalid OOB parameters");
        return false;
    }

    FiraStaticConfig cryptoConfig = {};
    cryptoConfig.sessionId = config.sessionId;
    cryptoConfig.channel = config.channel;
    cryptoConfig.preambleCodeIndex = config.preambleIndex;
    cryptoConfig.slotDurationRstu = config.slotDurationRstu;
    memcpy(cryptoConfig.keyInfo, config.keyInfo, 8);
    if (!FiraCrypto::deriveStatic(cryptoConfig, stsMaterial)) {
        Serial.println("[SESSION] FiRa KDF failed");
        return false;
    }

    const uint8_t previousChannel = radioConfig.chan;
    const uint8_t previousPreamble = radioConfig.txCode;
    radioConfig.chan = config.channel;
    radioConfig.txCode = config.preambleIndex;
    radioConfig.rxCode = config.preambleIndex;
    Serial.printf("[PHY] Reconfigure CH%d/P%d -> CH%d/P%d\n",
                  previousChannel, previousPreamble,
                  radioConfig.chan, radioConfig.txCode);
    if (!configureSessionPhy()) {
        Serial.println("[SESSION] PHY reconfiguration failed");
        return false;
    }
    dwt_configuretxrf(&txconfig_options);
    dwt_setrxantennadelay(kRxAntennaDelay);
    dwt_settxantennadelay(kTxAntennaDelay);
    dwt_setlnapamode(DWT_LNA_ENABLE | DWT_PA_ENABLE);
    dwt_setpanid(kPanId);
    dwt_setaddress16(static_cast<uint16_t>(kBoardAddress[0]) |
                     (static_cast<uint16_t>(kBoardAddress[1]) << 8));
    dwt_configureframefilter(DWT_FF_DISABLE, DWT_FF_DISABLE);
    dwt_configurestsmode(DWT_STS_MODE_ND);

    activeSession = config;
    sessionConfigured = true;
    state = RangingState::Configured;
    // Verified S25U mapping for Android keyInfo 07:08|01:02:03:04:05:06:
    // DW logical VUpper is IV|08:07 and the RIM crypto index is slot 1.
    // Start locked on that known-good tuple; the failure path still falls back
    // to the diagnostic sweep.
    rimSlotCandidate = kRimSlot;
    vUpperVariantCandidate = 1;
    cperrFramesOnCandidate = 0;
    stsKeyLoaded = false;
    slotLocked = true;
    registerReadbackPending = true;
    consecutiveFinalFailures = 0;
    replyDelayUs = (static_cast<uint32_t>(config.slotDurationRstu) * 5U + 3U) / 6U;
    updateBoardInfo();

    Serial.printf("[SESSION] id=0x%08lX phone=%02X:%02X board=%02X:%02X CH%d/P%d slot=%u RSTU\n",
                  static_cast<unsigned long>(config.sessionId),
                  config.phoneAddress[0], config.phoneAddress[1],
                  config.boardAddress[0], config.boardAddress[1],
                  config.channel, config.preambleIndex, config.slotDurationRstu);
    Serial.print("[SESSION] digest=");
    printHex(stsMaterial.configDigest, 16);
    Serial.print(" key=");
    printHex(stsMaterial.key, 16);
    Serial.print(" baseIV=");
    printHex(stsMaterial.baseIv, 16);
    Serial.print(" payloadKey=");
    printHex(stsMaterial.payloadKey, 16);
    Serial.printf(" phySTS0=%08lX", static_cast<unsigned long>(stsMaterial.phyStsIndexInit));
    Serial.println();
    notifyTelemetry();
    return true;
}

bool waitForTxComplete(uint32_t timeoutMs) {
    const uint32_t started = millis();
    while (millis() - started < timeoutMs) {
        if (dwt_read32bitreg(SYS_STATUS_ID) & SYS_STATUS_TXFRS_BIT_MASK) return true;
        delayMicroseconds(20);
    }
    return false;
}

bool sendSp3Response() {
    const uint32_t responseSlot = static_cast<uint32_t>(rimSlotCandidate) + 1U;
    const uint64_t target =
        (rimRxTimestamp + static_cast<uint64_t>(replyDelayUs) * UUS_TO_DWT_TIME) &
        0xFFFFFFFFFE00ULL;

    loadStsForSlot(responseSlot);
    dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
    const uint32_t targetCoarse = static_cast<uint32_t>(target >> 8);
    dwt_setdelayedtrxtime(targetCoarse);
    dwt_writetxfctrl(0, 0, 1);
    dwt_modify32bitoffsetreg(
        TX_FCTRL_ID,
        0,
        ~TX_FCTRL_TXPSR_BIT_MASK,
        static_cast<uint32_t>(DWT_PLEN_64) << TX_FCTRL_TXPSR_BIT_OFFSET
    );
    const uint32_t currentCoarse = dwt_readsystimestamphi32();
    lastRrmLeadCoarse = static_cast<int32_t>(targetCoarse - currentCoarse);
    lastRrmStartResult = dwt_starttx(DWT_START_TX_DELAYED);
    lastRrmTxCompleted = false;
    if (lastRrmStartResult != DWT_SUCCESS) {
        diagnostics.timeoutCount++;
        return false;
    }
    lastRrmTxCompleted = waitForTxComplete(20);
    if (!lastRrmTxCompleted) {
        diagnostics.timeoutCount++;
        return false;
    }

    responseTxTimestamp = get_tx_timestamp_u64();
    diagnostics.responseCount++;
    dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_TXFRS_BIT_MASK);

    // Qorvo's FiRa scheduler reloads V for every ranging frame. Do not depend
    // on the DW3000's internal AES counter after TX: explicitly load the RFM
    // slot IV, then enter RX well before the next 2 ms slot.
    loadStsForSlot(responseSlot + 1U);
    dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
    dwt_setrxtimeout(5000);
    if (dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS) {
        diagnostics.timeoutCount++;
        return false;
    }
    finalWaitStartedMs = millis();
    state = RangingState::WaitFinal;
    return true;
}

void armMeasurementReportReceiver() {
    // Slots 4 and 5 are ordinary secured IEEE 802.15.4 frames, not SP3
    // RFRAMEs. The S25U sends an encrypted MRM in slot 4 and waits for this
    // controlee's encrypted RRRM in slot 5.
    dwt_forcetrxoff();
    dwt_configurestsmode(DWT_STS_MODE_OFF);
    dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
    dwt_setrxtimeout(5000);
    if (dwt_rxenable(DWT_START_RX_IMMEDIATE) != DWT_SUCCESS) {
        diagnostics.timeoutCount++;
        armRimReceiver();
        return;
    }
    measurementWaitStartedMs = millis();
    state = RangingState::WaitMeasurementReport;
}

bool parseMeasurementPayload(
    const uint8_t *payload,
    size_t payloadLength,
    uint32_t phyStsIndex,
    MeasurementReport &report
) {
    if (payloadLength < 2) return false;
    const uint16_t ieHeader = readLe16(payload);
    const size_t ieLength = ieHeader & 0x07FFU;
    const uint8_t groupId = static_cast<uint8_t>((ieHeader >> 11) & 0x0FU);
    const bool payloadIe = (ieHeader & 0x8000U) != 0;
    if (!payloadIe || groupId != 2 || ieLength + 2U > payloadLength || ieLength < 11) {
        return false;
    }

    const uint8_t *cursor = payload + 2;
    const uint8_t *const ieEnd = cursor + ieLength;
    if (cursor[0] != 0xFF || cursor[1] != 0x18 || cursor[2] != 0x5A || cursor[3] != 4) {
        return false;
    }
    cursor += 4;

    const uint8_t control = *cursor++;
    const bool roundIndexPresent = (control & 0x02U) != 0;
    const uint8_t replyCount = static_cast<uint8_t>((control >> 2) & 0x3FU);
    if (replyCount == 0) return false;

    uint16_t nextRoundIndex = 0;
    if (roundIndexPresent) {
        if (cursor + 2 > ieEnd) return false;
        nextRoundIndex = readLe16(cursor);
        cursor += 2;
    }
    if (cursor + 4U + static_cast<size_t>(replyCount) * 6U > ieEnd) return false;

    const uint32_t firstRoundTrip = readLe32(cursor);
    cursor += 4;
    const uint32_t firstReply = readLe32(cursor + 2);
    uint32_t localDeviceReply = 0;
    bool localDeviceFound = false;
    for (uint8_t i = 0; i < replyCount; ++i) {
        const uint8_t *const entry = cursor + static_cast<size_t>(i) * 6U;
        if (entry[0] == activeSession.boardAddress[0] &&
            entry[1] == activeSession.boardAddress[1]) {
            localDeviceReply = readLe32(entry + 2);
            localDeviceFound = true;
            break;
        }
    }
    // This MVP is strictly unicast. Accept the sole entry even if a vendor
    // presents the two short-address octets in the opposite UI order.
    if (!localDeviceFound && replyCount == 1) {
        localDeviceReply = firstReply;
        localDeviceFound = true;
    }
    if (!localDeviceFound) return false;

    report.phyStsIndex = phyStsIndex;
    report.nextRoundIndex = nextRoundIndex;
    report.remoteRoundTripRctu = firstRoundTrip + firstReply - localDeviceReply;
    report.remoteReplyRctu = localDeviceReply;
    report.hoppingMode = (control & 0x01U) != 0;
    return true;
}

bool decodeMeasurementReport(
    const uint8_t *frame,
    size_t receivedLength,
    MeasurementReport &report
) {
    if (receivedLength < kFiraMacHeaderLength + kFiraMicLength + 2U) return false;
    if (readLe16(frame) != 0x2B49U ||
        frame[2] != activeSession.boardAddress[0] ||
        frame[3] != activeSession.boardAddress[1] ||
        frame[4] != 0x26 ||
        readLe16(frame + 5) != 0x0013U ||
        frame[7] != 0xFF || frame[8] != 0x18 || frame[9] != 0x5A ||
        readLe32(frame + 18) != activeSession.sessionId ||
        readLe16(frame + 26) != 0x3F00U) {
        return false;
    }

    const uint32_t phyStsIndex = readLe32(frame + 22);
    const uint16_t phoneAddressLe = readLe16(activeSession.phoneAddress);
    const uint16_t phoneAddressReversed =
        static_cast<uint16_t>((phoneAddressLe >> 8) | (phoneAddressLe << 8));
    const uint16_t sourceCandidates[2] = {phoneAddressLe, phoneAddressReversed};
    const size_t lengthCandidates[2] = {
        receivedLength >= 2 ? receivedLength - 2U : 0U,
        receivedLength,
    };

    uint8_t plaintext[kMaxMacFrameLength] = {};
    for (size_t lengthIndex = 0; lengthIndex < 2; ++lengthIndex) {
        const size_t frameLength = lengthCandidates[lengthIndex];
        if (frameLength < kFiraMacHeaderLength + kFiraMicLength ||
            frameLength > kMaxMacFrameLength ||
            (lengthIndex == 1 && lengthCandidates[1] == lengthCandidates[0])) {
            continue;
        }
        const size_t ciphertextLength =
            frameLength - kFiraMacHeaderLength - kFiraMicLength;
        const uint8_t *const ciphertext = frame + kFiraMacHeaderLength;
        const uint8_t *const mic = ciphertext + ciphertextLength;

        for (size_t addressIndex = 0; addressIndex < 2; ++addressIndex) {
            if (addressIndex == 1 && sourceCandidates[1] == sourceCandidates[0]) continue;
            if (!FiraCrypto::decryptPayload(
                    stsMaterial,
                    sourceCandidates[addressIndex],
                    kMeasurementReportSlot,
                    frame,
                    kFiraMacHeaderLength,
                    ciphertext,
                    ciphertextLength,
                    mic,
                    plaintext)) {
                continue;
            }
            return parseMeasurementPayload(
                plaintext,
                ciphertextLength,
                phyStsIndex,
                report
            );
        }
    }
    return false;
}

bool calculateTof(const MeasurementReport &report, int32_t &tofRctu) {
    const uint32_t localReplyRctu =
        static_cast<uint32_t>(responseTxTimestamp - rimRxTimestamp);
    const uint32_t localRoundTripRctu =
        static_cast<uint32_t>(finalRxTimestamp - responseTxTimestamp);

    // A normal 2 ms-slot exchange is about 128 million RCTU per interval.
    // Reject corrupt/decrypted-but-invalid timing fields before signed 64-bit
    // multiplication.
    constexpr uint32_t kMaximumValidIntervalRctu = 1000000000U;
    if (report.remoteRoundTripRctu == 0 || report.remoteReplyRctu == 0 ||
        localReplyRctu == 0 || localRoundTripRctu == 0 ||
        report.remoteRoundTripRctu > kMaximumValidIntervalRctu ||
        report.remoteReplyRctu > kMaximumValidIntervalRctu ||
        localReplyRctu > kMaximumValidIntervalRctu ||
        localRoundTripRctu > kMaximumValidIntervalRctu) {
        return false;
    }

    const int64_t numerator =
        static_cast<int64_t>(report.remoteRoundTripRctu) * localRoundTripRctu -
        static_cast<int64_t>(report.remoteReplyRctu) * localReplyRctu;
    const int64_t denominator =
        static_cast<int64_t>(report.remoteRoundTripRctu) + localRoundTripRctu +
        report.remoteReplyRctu + localReplyRctu;
    if (denominator == 0) return false;
    const int64_t result = numerator / denominator;
    if (result < INT32_MIN || result > INT32_MAX) return false;
    tofRctu = static_cast<int32_t>(result);
    return true;
}

size_t buildResultReportFrame(
    const MeasurementReport &measurement,
    int32_t tofRctu,
    uint8_t frame[kMaxMacFrameLength]
) {
    memset(frame, 0, kMaxMacFrameLength);
    putLe16(frame, 0x2B49U);
    frame[2] = activeSession.phoneAddress[0];
    frame[3] = activeSession.phoneAddress[1];
    frame[4] = 0x26; // ENC-MIC64, frame counter suppressed.
    putLe16(frame + 5, 0x0013U);
    frame[7] = 0xFF;
    frame[8] = 0x18;
    frame[9] = 0x5A;
    memset(frame + 10, 0x08, 8);
    putLe32(frame + 18, activeSession.sessionId);
    putLe32(frame + 22, measurement.phyStsIndex + 1U);
    putLe16(frame + 26, 0x3F00U); // Header termination IE 1.

    const bool negativeTof = tofRctu < 0;
    const size_t resultIeLength = negativeTof ? 13U : 9U;
    uint8_t plaintext[15] = {};
    putLe16(
        plaintext,
        static_cast<uint16_t>(0x8000U | (2U << 11) | resultIeLength)
    );
    plaintext[2] = 0xFF;
    plaintext[3] = 0x18;
    plaintext[4] = 0x5A;
    plaintext[5] = 5; // FiRa Result Report Message (RRRM).
    plaintext[6] = static_cast<uint8_t>(0x01U | (negativeTof ? 0x10U : 0U));
    putLe32(plaintext + 7, negativeTof ? 0U : static_cast<uint32_t>(tofRctu));
    if (negativeTof) {
        putLe32(
            plaintext + 11,
            static_cast<uint32_t>(-static_cast<int64_t>(tofRctu))
        );
    }

    const size_t plaintextLength = resultIeLength + 2U;
    uint8_t mic[kFiraMicLength];
    const uint16_t boardAddress = readLe16(activeSession.boardAddress);
    if (!FiraCrypto::encryptPayload(
            stsMaterial,
            boardAddress,
            kResultReportSlot,
            frame,
            kFiraMacHeaderLength,
            plaintext,
            plaintextLength,
            frame + kFiraMacHeaderLength,
            mic)) {
        return 0;
    }
    memcpy(
        frame + kFiraMacHeaderLength + plaintextLength,
        mic,
        sizeof(mic)
    );
    return kFiraMacHeaderLength + plaintextLength + sizeof(mic);
}

bool sendResultReport(const MeasurementReport &measurement, int32_t tofRctu) {
    lastResultReportLeadCoarse = 0;
    lastResultReportStartResult = DWT_ERROR;
    lastResultReportTxCompleted = false;
    uint8_t frame[kMaxMacFrameLength];
    const size_t frameLengthWithoutFcs =
        buildResultReportFrame(measurement, tofRctu, frame);
    if (frameLengthWithoutFcs == 0) return false;

    const uint64_t target =
        (measurementRxTimestamp + static_cast<uint64_t>(replyDelayUs) * UUS_TO_DWT_TIME) &
        0xFFFFFFFFFE00ULL;
    const uint32_t targetCoarse = static_cast<uint32_t>(target >> 8);

    dwt_forcetrxoff();
    dwt_configurestsmode(DWT_STS_MODE_OFF);
    dwt_write32bitreg(SYS_STATUS_ID, 0x3FFF7FFF);
    dwt_setdelayedtrxtime(targetCoarse);
    if (dwt_writetxdata(
            static_cast<uint16_t>(frameLengthWithoutFcs),
            frame,
            0) != DWT_SUCCESS) {
        return false;
    }
    dwt_writetxfctrl(
        static_cast<uint16_t>(frameLengthWithoutFcs + 2U),
        0,
        0
    );

    const uint32_t currentCoarse = dwt_readsystimestamphi32();
    lastResultReportLeadCoarse = static_cast<int32_t>(targetCoarse - currentCoarse);
    lastResultReportStartResult = dwt_starttx(DWT_START_TX_DELAYED);
    if (lastResultReportStartResult != DWT_SUCCESS) return false;
    lastResultReportTxCompleted = waitForTxComplete(20);
    if (!lastResultReportTxCompleted) return false;
    dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_TXFRS_BIT_MASK);
    return true;
}

void handleRim(uint32_t status) {
    rimRxTimestamp = get_rx_timestamp_u64();
    diagnostics.rimCount++;
    int16_t quality = 0;
    const int stsMargin = dwt_readstsquality(&quality);
    diagnostics.lastStsQuality = static_cast<int8_t>(constrain(quality, -128, 127));
    diagnostics.lastCperr = (status & SYS_STATUS_CPERR_BIT_MASK) != 0;

    dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);
    if (diagnostics.lastCperr) diagnostics.cperrCount++;
    // Qorvo's API defines dwt_readstsquality() >= 0 as a usable STS. CPERR is
    // a summary warning and can remain asserted for a frame whose accumulated
    // STS quality is valid (observed q=62 with STS_LEN_64 on the S25U). Using
    // CPERR alone discards the authenticated RIM and prevents any response.
    if (stsMargin < 0) {
        // Once locked, this is the RCM preceding the authenticated RIM. Keep
        // the radio path free of UART and BLE work so the following RIM can be
        // handled and its RRM scheduled inside the 2 ms slot boundary.
        if (slotLocked) {
            armRimReceiver();
            return;
        }

        const uint8_t testedSlot = rimSlotCandidate;
        const uint8_t testedVariant = vUpperVariantCandidate;
        // A deferred FiRa round sends an RCM control frame and an SP3 RIM from
        // the Android controller. Keep each candidate for both received frames.
        cperrFramesOnCandidate++;
        if (cperrFramesOnCandidate < 2) {
            armRimReceiver();
            return;
        }
        advanceStsCandidate();
        armRimReceiver();
        Serial.printf("[SWEEP] bad=%u(%s)/%u q=%d margin=%d next=%u(%s)/%u\n",
                      testedVariant,
                      vUpperVariantName(testedVariant),
                      testedSlot,
                      diagnostics.lastStsQuality,
                      stsMargin,
                      vUpperVariantCandidate,
                      vUpperVariantName(vUpperVariantCandidate),
                      rimSlotCandidate);
        notifyTelemetry();
        return;
    }

    slotLocked = true;
    cperrFramesOnCandidate = 0;
    // The RRM belongs to the immediately following 2 ms FiRa slot. Schedule
    // it before any UART output: one long Serial.printf() is enough to make a
    // DW3000 delayed transmission late and return DWT_ERROR.
    const bool responseScheduled = sendSp3Response();
    if (!responseScheduled) {
        const int32_t leadUs = static_cast<int32_t>(
            (static_cast<int64_t>(lastRrmLeadCoarse) * 256LL) / UUS_TO_DWT_TIME
        );
        Serial.printf("[RRM] delayed TX failed at %lu us\n", static_cast<unsigned long>(replyDelayUs));
        Serial.printf("[RRM] lead=%ldus start=%d tx=%d\n",
                      static_cast<long>(leadUs),
                      lastRrmStartResult,
                      lastRrmTxCompleted);
        armRimReceiver();
        notifyTelemetry();
    }
}

void handleFinal(uint32_t status) {
    finalRxTimestamp = get_rx_timestamp_u64();
    diagnostics.lastCperr = (status & SYS_STATUS_CPERR_BIT_MASK) != 0;
    int16_t quality = 0;
    const int stsMargin = dwt_readstsquality(&quality);
    diagnostics.lastStsQuality = static_cast<int8_t>(constrain(quality, -128, 127));
    dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);

    if (diagnostics.lastCperr) diagnostics.cperrCount++;
    if (stsMargin >= 0) {
        diagnostics.finalCount++;
        consecutiveFinalFailures = 0;
        // Do not print or notify here: only one 2 ms slot remains before the
        // controller's MRM. Enter SP0 RX immediately.
        armMeasurementReportReceiver();
        return;
    } else {
        consecutiveFinalFailures++;
    }
    if (consecutiveFinalFailures >= 5) {
        slotLocked = false;
        advanceStsCandidate();
        consecutiveFinalFailures = 0;
    }
    armRimReceiver();
    notifyTelemetry();
}

void handleMeasurementReport(uint32_t status) {
    measurementRxTimestamp = get_rx_timestamp_u64();
    const uint16_t receivedLength = static_cast<uint16_t>(
        dwt_read32bitreg(RX_FINFO_ID) & RX_FINFO_RXFLEN_BIT_MASK
    );
    uint8_t frame[kMaxMacFrameLength] = {};
    if (receivedLength > 0 && receivedLength <= sizeof(frame)) {
        dwt_readrxdata(frame, receivedLength, 0);
    }
    dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_RXFR_BIT_MASK | SYS_STATUS_ALL_RX_ERR);

    MeasurementReport measurement = {};
    const bool decoded =
        receivedLength <= sizeof(frame) &&
        decodeMeasurementReport(frame, receivedLength, measurement);
    int32_t tofRctu = 0;
    const bool timingValid = decoded && calculateTof(measurement, tofRctu);
    const bool reportSent = timingValid && sendResultReport(measurement, tofRctu);

    if (decoded) diagnostics.measurementReportCount++;
    else diagnostics.macDecryptErrorCount++;
    if (timingValid) {
        diagnostics.lastTofRctu = tofRctu;
        const int64_t distanceMm =
            static_cast<int64_t>(tofRctu) * 299702547000LL / 63897600000LL;
        if (distanceMm < INT32_MIN) diagnostics.lastDistanceMm = INT32_MIN;
        else if (distanceMm > INT32_MAX) diagnostics.lastDistanceMm = INT32_MAX;
        else diagnostics.lastDistanceMm = static_cast<int32_t>(distanceMm);
    }
    if (reportSent) diagnostics.resultReportCount++;
    else diagnostics.timeoutCount++;

    const int32_t leadUs = static_cast<int32_t>(
        (static_cast<int64_t>(lastResultReportLeadCoarse) * 256LL) /
        UUS_TO_DWT_TIME
    );
    if (reportSent) {
        Serial.printf(
            "[RANGE] exchange=%lu MRM=%lu RRRM=%lu tof=%ld RCTU distance=%ld mm lead=%ldus tx=%d/%d phy=%08lX\n",
            static_cast<unsigned long>(diagnostics.finalCount),
            static_cast<unsigned long>(diagnostics.measurementReportCount),
            static_cast<unsigned long>(diagnostics.resultReportCount),
            static_cast<long>(tofRctu),
            static_cast<long>(diagnostics.lastDistanceMm),
            static_cast<long>(leadUs),
            lastResultReportStartResult,
            lastResultReportTxCompleted,
            static_cast<unsigned long>(measurement.phyStsIndex)
        );
    } else {
        Serial.printf(
            "[MRM] failed len=%u status=%08lX decoded=%d timing=%d lead=%ldus tx=%d/%d raw=",
            receivedLength,
            static_cast<unsigned long>(status),
            decoded,
            timingValid,
            static_cast<long>(leadUs),
            lastResultReportStartResult,
            lastResultReportTxCompleted
        );
        printHex(frame, min(static_cast<size_t>(receivedLength), sizeof(frame)));
        Serial.println();
    }

    armRimReceiver();
    notifyTelemetry();
}

void processRadio() {
    if (state != RangingState::WaitRim &&
        state != RangingState::WaitFinal &&
        state != RangingState::WaitMeasurementReport) {
        return;
    }
    const uint32_t status = dwt_read32bitreg(SYS_STATUS_ID);
    if (status & SYS_STATUS_RXFR_BIT_MASK) {
        if (state == RangingState::WaitRim) handleRim(status);
        else if (state == RangingState::WaitFinal) handleFinal(status);
        else handleMeasurementReport(status);
        return;
    }

    if (status & (SYS_STATUS_ALL_RX_TO | SYS_STATUS_ALL_RX_ERR)) {
        diagnostics.timeoutCount++;
        dwt_write32bitreg(SYS_STATUS_ID, SYS_STATUS_ALL_RX_TO | SYS_STATUS_ALL_RX_ERR);
        if (state == RangingState::WaitFinal) {
            consecutiveFinalFailures++;
            if (consecutiveFinalFailures >= 5) slotLocked = false;
        }
        armRimReceiver();
    } else if (
        state == RangingState::WaitMeasurementReport &&
        millis() - measurementWaitStartedMs > 20
    ) {
        diagnostics.timeoutCount++;
        Serial.println("[MRM] slot 4 receive timeout; returning to RIM search");
        armRimReceiver();
    } else if (state == RangingState::WaitFinal && millis() - finalWaitStartedMs > 20) {
        diagnostics.timeoutCount++;
        consecutiveFinalFailures++;
        armRimReceiver();
    }
}

void stopRanging() {
    dwt_forcetrxoff();
    state = sessionConfigured ? RangingState::Configured : RangingState::Idle;
    notifyTelemetry();
}

void processPendingBleWork() {
    bool apply = false;
    SessionConfig next = {};
    int command = -1;
    portENTER_CRITICAL(&pendingMux);
    if (hasPendingSession) {
        next = pendingSession;
        hasPendingSession = false;
        apply = true;
    }
    command = pendingCommand;
    pendingCommand = -1;
    portEXIT_CRITICAL(&pendingMux);

    if (apply && !applySession(next)) state = RangingState::Error;
    switch (command) {
        case 0:
            stopRanging();
            Serial.println("[CMD] stop");
            break;
        case 1:
            if (sessionConfigured) {
                Serial.println("[CMD] start");
                armRimReceiver();
            }
            break;
        case 2:
            resetDiagnostics();
            Serial.println("[CMD] counters reset");
            break;
        default:
            break;
    }
}

void processSerial() {
    if (!Serial.available()) return;
    const char command = static_cast<char>(Serial.read());
    if (command >= '0' && command <= '7') {
        rimSlotCandidate = static_cast<uint8_t>(command - '0');
        vUpperVariantCandidate = 0;
        cperrFramesOnCandidate = 0;
        slotLocked = true;
        Serial.printf("[SERIAL] forced RIM slot index %u\n", rimSlotCandidate);
        if (state == RangingState::WaitRim ||
            state == RangingState::WaitFinal ||
            state == RangingState::WaitMeasurementReport) {
            armRimReceiver();
        }
    } else if (command == '+') {
        replyDelayUs += 50;
        Serial.printf("[SERIAL] reply delay %lu us\n", static_cast<unsigned long>(replyDelayUs));
    } else if (command == '-' && replyDelayUs >= 100) {
        replyDelayUs -= 50;
        Serial.printf("[SERIAL] reply delay %lu us\n", static_cast<unsigned long>(replyDelayUs));
    } else if (command == 's' || command == 'S') {
        Serial.printf("[STATUS] state=%u slot=%u locked=%d delay=%lu RIM=%lu RRM=%lu RFM=%lu MRM=%lu RRRM=%lu MACERR=%lu TOF=%ld DIST=%ldmm CPERR=%lu TO=%lu\n",
                      static_cast<unsigned>(state), rimSlotCandidate, slotLocked,
                      static_cast<unsigned long>(replyDelayUs),
                      static_cast<unsigned long>(diagnostics.rimCount),
                      static_cast<unsigned long>(diagnostics.responseCount),
                      static_cast<unsigned long>(diagnostics.finalCount),
                      static_cast<unsigned long>(diagnostics.measurementReportCount),
                      static_cast<unsigned long>(diagnostics.resultReportCount),
                      static_cast<unsigned long>(diagnostics.macDecryptErrorCount),
                      static_cast<long>(diagnostics.lastTofRctu),
                      static_cast<long>(diagnostics.lastDistanceMm),
                      static_cast<unsigned long>(diagnostics.cperrCount),
                      static_cast<unsigned long>(diagnostics.timeoutCount));
    }
}
} // namespace

void setup() {
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n=== S25U <-> ESP32-WROVER + DW3000 FiRa MVP ===");

    const bool cryptoVectorsPassed = FiraCrypto::selfTest();
    const bool vUpperVectorPassed = s25VUpperSelfTest();
    kdfSelfTestPassed = cryptoVectorsPassed && vUpperVectorPassed;
    Serial.printf("[KDF] Qorvo/S25U vectors: %s\n", cryptoVectorsPassed ? "PASS" : "FAIL");
    Serial.printf("[STS] S25U VUpper vector: %s\n", vUpperVectorPassed ? "PASS" : "FAIL");
    if (!kdfSelfTestPassed) {
        state = RangingState::Error;
        Serial.println("[FATAL] Refusing UWB because FiRa KDF self-test failed");
    }

    dwReady = kdfSelfTestPassed && initializeDw3000();
    if (!dwReady) state = RangingState::Error;
    setupBle();
    Serial.println("[READY] Connect the Android MVP app over BLE");
    Serial.println("[SERIAL] s=status, 0..7=force RIM STS slot, +/-=adjust response delay 50 us");
}

void loop() {
    processPendingBleWork();
    processRadio();
    processSerial();

    static uint32_t lastTelemetryMs = 0;
    const bool radioTimingCritical =
        state == RangingState::WaitRim ||
        state == RangingState::WaitFinal ||
        state == RangingState::WaitMeasurementReport;
    if (!radioTimingCritical && millis() - lastTelemetryMs >= 1000) {
        lastTelemetryMs = millis();
        notifyTelemetry();
    }
    if (radioTimingCritical) delayMicroseconds(40);
    else delay(1);
}
