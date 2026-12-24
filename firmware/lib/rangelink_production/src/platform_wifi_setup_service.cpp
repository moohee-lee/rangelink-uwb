#include "rangelink_production/platform_wifi.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <WiFi.h>
#include <esp_event.h>
#include <esp_heap_caps.h>
#include <esp_https_server.h>
#include <esp_netif.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <freertos/semphr.h>
#include <fcntl.h>
#include <lwip/sockets.h>
#include <new>
#include <stdio.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/captive_dns.h"

namespace rangelink {
namespace production {
namespace {

constexpr size_t kMaximumRequestBodyBytes = 255;
constexpr char kTokenHeader[] = "X-RangeLink-Setup-Token";

ESP_EVENT_DEFINE_BASE(kWifiSetupControlEvent);

struct ApStopRequest final {
    StaticSemaphore_t completion_storage;
    SemaphoreHandle_t completion;
    bool stopped;
};

void stopApOnEventLoop(void *argument, esp_event_base_t, int32_t, void *) {
    ApStopRequest &request = *static_cast<ApStopRequest *>(argument);
    request.stopped = WiFi.softAPdisconnect(true);
    xSemaphoreGive(request.completion);
}

bool stopAccessPointSafely() {
    // Arduino 3.3.11 deletes AP's event group before unregistering its IDF
    // callback. Run teardown on that same event loop so an in-flight AP
    // disconnect callback cannot touch the deleted event group on another CPU.
    ApStopRequest request{};
    request.completion = xSemaphoreCreateBinaryStatic(&request.completion_storage);
    if (request.completion == nullptr) return false;
    esp_event_handler_instance_t handler = nullptr;
    if (esp_event_handler_instance_register(
            kWifiSetupControlEvent, 1, stopApOnEventLoop, &request, &handler) != ESP_OK) {
        vSemaphoreDelete(request.completion);
        return false;
    }
    const bool posted = esp_event_post(
        kWifiSetupControlEvent, 1, nullptr, 0, pdMS_TO_TICKS(1000)) == ESP_OK;
    const bool completed = posted &&
        xSemaphoreTake(request.completion, pdMS_TO_TICKS(5000)) == pdTRUE;
    // Unregister also joins any currently executing handler before the stack
    // context is released. Queued-but-not-started events can no longer use it.
    ESP_ERROR_CHECK(esp_event_handler_instance_unregister(kWifiSetupControlEvent, 1, handler));
    vSemaphoreDelete(request.completion);
    return completed && request.stopped;
}

const char kSetupPage[] =
    "<!doctype html><html lang=ko><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>RangeLink Wi-Fi</title><style>body{font:16px system-ui;max-width:28em;margin:2em auto;padding:1em}input,select,button{font:inherit;box-sizing:border-box;width:100%;padding:.6em;margin:.3em 0 1em}p{white-space:pre-wrap}</style><h1>Wi-Fi 설정</h1><form id=f><label for=n>검색된 Wi-Fi (2.4 GHz)</label><select id=n><option value=\"\">직접 입력</option></select><button id=r type=button>다시 검색</button><label for=s>SSID</label><input id=s maxlength=32 required autocomplete=off><label for=p>비밀번호</label><input id=p type=password maxlength=64 autocomplete=new-password><button id=b disabled>Apply</button></form><p id=o role=status></p><script>\n"
    "let t='';const h=s=>Array.from(new TextEncoder().encode(s),x=>x.toString(16).padStart(2,'0')).join('');\n"
    "const z=m=>new Promise(r=>setTimeout(r,m));\n"
    "const labels={OPEN:'Wi-Fi를 선택하거나 직접 입력하세요.',CONNECTING:'접속 중…',CONNECTED:'접속 정보를 저장했습니다. 휴대폰을 집 Wi-Fi로 연결하고 SmartThings → 기기 추가 → 주변 검색을 누르세요. 최초 등록은 AP 종료 후 2분간 허용됩니다. 시간이 지나면 FLASH를 7초 누르고 놓은 뒤 다시 검색하세요.',FAILED:'접속 실패',RATE_LIMITED:'잠시 후 다시 시도하세요.',EXPIRED:'설정 시간이 끝났습니다. FLASH를 12초 눌러 다시 여세요.'};\n"
    "async function get(url){let a=await fetch(url,{cache:'no-store',headers:{'X-RangeLink-Setup-Token':t}});if(!a.ok)throw Error();return a.json()}\n"
    "async function scan(){r.disabled=true;try{for(let i=0;i<20;i++){let x=await get('/v1/networks'+(i?'':'?refresh=1'));if(!x.scanning){n.replaceChildren(new Option('직접 입력',''));for(let hex of x.ssids){try{let name=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(hex.match(/../g),v=>parseInt(v,16)));n.add(new Option(name,name))}catch{}}return}await z(500)}}catch{o.textContent='검색할 수 없습니다. SSID를 직접 입력하세요.'}finally{r.disabled=false}}\n"
    "n.onchange=()=>{if(n.value)s.value=n.value};r.onclick=scan;\n"
    "async function q(){for(let i=0;i<60;i++){await z(500);let x=await get('/v1/status');o.textContent=(labels[x.status]||x.status)+(x.failure!='NONE'?': '+x.failure:'');if(x.status=='CONNECTED')return true;if(x.status=='FAILED'||x.status=='RATE_LIMITED')return false}o.textContent='접속 확인 시간이 지났습니다. 상태를 다시 확인하세요.';return false}\n"
    "f.onsubmit=async e=>{e.preventDefault();if(!t)return;const ssid=h(s.value),psk=h(p.value);if(!ssid||ssid.length>64||psk.length>128){o.textContent='SSID는 32바이트, 비밀번호는 64바이트까지 입력할 수 있습니다.';return}b.disabled=true;r.disabled=true;o.textContent=labels.CONNECTING;let done=false;try{let a=await fetch('/v1/wifi',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-RangeLink-Setup-Token':t},body:'ssid='+ssid+'&psk='+psk});p.value='';if(!a.ok)throw Error();done=await q()}catch{o.textContent='연결이 끊겼거나 요청이 거부되었습니다. 보드의 Wi-Fi에 연결한 뒤 다시 확인하세요.'}finally{if(!done){b.disabled=false;r.disabled=false}}};\n"
    "(async()=>{try{let x=await get('/v1/session');t=x.csrf;b.disabled=false;o.textContent=labels.OPEN;await scan()}catch{o.textContent='설정 화면을 열 수 없습니다. FLASH를 12초 눌러 다시 여세요.'}})();\n"
    "</script></html>";

void setSecurityHeaders(httpd_req_t *request) {
    // The physical client/session token outlives individual TLS sockets.
    // Closing after the response prevents idle/overlapping 16 KiB TLS receive
    // buffers from starving the durable Wi-Fi store on this small MCU.
    (void)httpd_resp_set_hdr(request, "Connection", "close");
    (void)httpd_sess_trigger_close(request->handle, httpd_req_to_sockfd(request));
    (void)httpd_resp_set_hdr(request, "Cache-Control", "no-store");
    (void)httpd_resp_set_hdr(request, "Pragma", "no-cache");
    (void)httpd_resp_set_hdr(request, "X-Content-Type-Options", "nosniff");
    (void)httpd_resp_set_hdr(request, "X-Frame-Options", "DENY");
    (void)httpd_resp_set_hdr(
        request, "Content-Security-Policy",
        "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
}

uint64_t requestNowMs() {
    const int64_t micros = esp_timer_get_time();
    return micros <= 0 ? 0 : static_cast<uint64_t>(micros) / 1000U;
}

uint32_t clientIpv4(httpd_req_t *request) {
    const int descriptor = httpd_req_to_sockfd(request);
    sockaddr_storage peer = {};
    socklen_t length = sizeof(peer);
    if (descriptor < 0 || getpeername(
            descriptor, reinterpret_cast<sockaddr *>(&peer), &length) != 0) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] HTTPS peer lookup failed");
#endif
        return 0;
    }
    if (peer.ss_family == AF_INET && length >= sizeof(sockaddr_in)) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] HTTPS IPv4 peer accepted");
#endif
        return reinterpret_cast<const sockaddr_in *>(&peer)->sin_addr.s_addr;
    }
#if defined(CONFIG_LWIP_IPV6) && CONFIG_LWIP_IPV6
    // CONFIG_LWIP_IPV6 makes esp_http_server listen on a dual-stack IPv6
    // socket. IPv4 SoftAP clients therefore arrive as ::ffff:a.b.c.d even
    // though DHCP assigned them an IPv4 address. Normalize only that exact
    // mapped form; native IPv6 peers remain outside this IPv4-bound session.
    if (peer.ss_family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
        const sockaddr_in6 *peer6 =
            reinterpret_cast<const sockaddr_in6 *>(&peer);
        static constexpr uint8_t kMappedPrefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
        };
        static constexpr uint8_t kCompatiblePrefix[12] = {};
        const bool mapped = memcmp(
            peer6->sin6_addr.s6_addr, kMappedPrefix,
            sizeof(kMappedPrefix)) == 0;
        const bool compatible = memcmp(
            peer6->sin6_addr.s6_addr, kCompatiblePrefix,
            sizeof(kCompatiblePrefix)) == 0;
        if (mapped || compatible) {
            uint32_t mapped_ipv4 = 0;
            memcpy(&mapped_ipv4, &peer6->sin6_addr.s6_addr[12],
                   sizeof(mapped_ipv4));
#if defined(RANGELINK_INTEGRATION)
            if (mapped) {
                Serial.println(
                    "[RANGELINK][INTEGRATION] HTTPS mapped IPv4 peer accepted");
            } else {
                Serial.println(
                    "[RANGELINK][INTEGRATION] HTTPS compatible IPv4 peer accepted");
            }
#endif
            return mapped_ipv4;
        }
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] HTTPS native IPv6 peer rejected");
#endif
        return 0;
    }
#endif
#if defined(RANGELINK_INTEGRATION)
    Serial.println("[RANGELINK][INTEGRATION] HTTPS peer family rejected");
#endif
    return 0;
}

bool decodeHex(
    const char *input,
    uint8_t *output,
    size_t capacity,
    uint8_t &length
) {
    length = 0;
    if (input == nullptr || output == nullptr) return false;
    const size_t encoded = strlen(input);
    if ((encoded & 1U) != 0 || encoded / 2U > capacity) return false;
    for (size_t index = 0; index < encoded; index += 2) {
        const char high = input[index];
        const char low = input[index + 1];
        const int first = high >= '0' && high <= '9' ? high - '0'
            : high >= 'a' && high <= 'f' ? high - 'a' + 10
            : high >= 'A' && high <= 'F' ? high - 'A' + 10 : -1;
        const int second = low >= '0' && low <= '9' ? low - '0'
            : low >= 'a' && low <= 'f' ? low - 'a' + 10
            : low >= 'A' && low <= 'F' ? low - 'A' + 10 : -1;
        if (first < 0 || second < 0) {
            CryptoProvider::secureZero(output, capacity);
            return false;
        }
        output[length++] = static_cast<uint8_t>((first << 4) | second);
    }
    return true;
}

void encodeHex(const uint8_t *input, size_t length, char *output) {
    static constexpr char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < length; ++index) {
        output[index * 2] = digits[input[index] >> 4U];
        output[index * 2 + 1] = digits[input[index] & 0x0FU];
    }
    output[length * 2] = '\0';
}

const char *failureName(WifiCredentialFailure failure) {
    switch (failure) {
        case WifiCredentialFailure::AuthFailed: return "AUTH_FAILED";
        case WifiCredentialFailure::SsidNotFound: return "SSID_NOT_FOUND";
        case WifiCredentialFailure::DhcpTimeout: return "DHCP_TIMEOUT";
        case WifiCredentialFailure::NetworkUnreachable:
            return "NETWORK_UNREACHABLE";
        case WifiCredentialFailure::StorageError: return "STORAGE_ERROR";
        case WifiCredentialFailure::InternalRetry: return "INTERNAL_RETRY";
        case WifiCredentialFailure::None: return "NONE";
    }
    return "INTERNAL_RETRY";
}

const char *statusName(WifiSetupSessionStatus status) {
    switch (status) {
        case WifiSetupSessionStatus::Open: return "OPEN";
        case WifiSetupSessionStatus::Connecting: return "CONNECTING";
        case WifiSetupSessionStatus::Connected: return "CONNECTED";
        case WifiSetupSessionStatus::Failed: return "FAILED";
        case WifiSetupSessionStatus::Expired: return "EXPIRED";
        case WifiSetupSessionStatus::RateLimited: return "RATE_LIMITED";
        case WifiSetupSessionStatus::Closed: return "CLOSED";
    }
    return "CLOSED";
}

} // namespace

struct WifiSoftApSetupService::Impl {
    struct ScanSnapshot {
        uint8_t ssids[16][32];
        uint8_t lengths[16];
        uint8_t count;
    };
    httpd_handle_t server;
    httpd_handle_t browser_server = nullptr;
    int dns_socket = -1;
    esp_event_handler_instance_t scan_handler = nullptr;
    portMUX_TYPE scan_mux = portMUX_INITIALIZER_UNLOCKED;
    bool scan_requested = false;
    bool scan_running = false;
    bool scan_done = false;
    bool scan_ready = false;
    uint64_t scan_started_ms = 0;
    uint8_t ssids[16][32] = {};
    uint8_t ssid_lengths[16] = {};
    uint8_t ssid_count = 0;
    WifiSetupSession session;
    WifiSetupCredentialSink *sink;
    core::FixedBytes<16> board_id;
    bool controller_claim_required;
    bool ap_started;

    Impl() : server(nullptr), session(), sink(nullptr), board_id{},
             controller_claim_required(false), ap_started(false) {}

    static Impl *from(httpd_req_t *request) {
        return static_cast<Impl *>(request->user_ctx);
    }

    static bool apClient(uint32_t ipv4) {
        if (ipv4 == 0) return false;
        wifi_sta_list_t stations = {};
        esp_netif_pair_mac_ip_t client = {};
        esp_netif_t *netif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
        if (netif == nullptr || esp_wifi_ap_get_sta_list(&stations) != ESP_OK ||
            stations.num != 1) return false;
        memcpy(client.mac, stations.sta[0].mac, sizeof(client.mac));
        return esp_netif_dhcps_get_clients_by_mac(netif, 1, &client) == ESP_OK &&
            client.ip.addr == ipv4;
    }

    static uint32_t client(httpd_req_t *request) {
        const uint32_t ip = clientIpv4(request);
        return apClient(ip) ? ip : 0;
    }

    static void scanFinished(void *argument, esp_event_base_t, int32_t, void *) {
        Impl *self = static_cast<Impl *>(argument);
        portENTER_CRITICAL(&self->scan_mux);
        self->scan_done = true;
        portEXIT_CRITICAL(&self->scan_mux);
    }

    void stopScan() {
        portENTER_CRITICAL(&scan_mux);
        const bool running = scan_running;
        scan_running = false;
        scan_requested = false;
        portEXIT_CRITICAL(&scan_mux);
        if (running) {
            (void)esp_wifi_scan_stop();
            (void)esp_wifi_clear_ap_list();
        }
    }

    void pollScan(uint64_t now_ms) {
        const auto status = session.status();
        if (status != WifiSetupSessionStatus::Open && status != WifiSetupSessionStatus::Failed) {
            stopScan();
            return;
        }
        portENTER_CRITICAL(&scan_mux);
        const bool start = scan_requested && !scan_running;
        if (start) {
            scan_requested = false;
            scan_running = true;
            scan_ready = false;
            scan_done = false;
            scan_started_ms = now_ms;
        }
        bool done = scan_running && scan_done;
        const bool timeout = scan_running && now_ms - scan_started_ms >= 10000;
        portEXIT_CRITICAL(&scan_mux);
        if (start) {
            wifi_scan_config_t configuration = {};
            configuration.scan_type = WIFI_SCAN_TYPE_ACTIVE;
            configuration.scan_time.active.max = 120;
            if (esp_wifi_scan_start(&configuration, false) != ESP_OK) {
                portENTER_CRITICAL(&scan_mux);
                scan_running = false;
                scan_ready = true;
                ssid_count = 0;
                portEXIT_CRITICAL(&scan_mux);
            }
        }
        if (!done && !timeout) return;
        // Consume SDK-owned records one at a time. A 16-record array exceeds
        // the audited 1024-byte project frame limit on Xtensa.
        ScanSnapshot next = {};
        wifi_ap_record_t record = {};
        uint16_t count = 0;
        if (timeout && !done) (void)esp_wifi_scan_stop();
        if (done && esp_wifi_scan_get_ap_num(&count) == ESP_OK) {
            for (size_t i = 0; i < count && i < 16; ++i) {
                if (esp_wifi_scan_get_ap_record(&record) != ESP_OK) {
                    next = {};
                    break;
                }
                const size_t length = strnlen(reinterpret_cast<const char *>(record.ssid), 32);
                if (length == 0) continue;
                bool duplicate = false;
                for (size_t j = 0; j < next.count; ++j) {
                    if (next.lengths[j] == length && memcmp(next.ssids[j], record.ssid, length) == 0) duplicate = true;
                }
                if (duplicate) continue;
                memcpy(next.ssids[next.count], record.ssid, length);
                next.lengths[next.count++] = static_cast<uint8_t>(length);
            }
        }
        // The single-record API releases each consumed record; clear the
        // remainder on success, truncation, timeout and read failure alike.
        (void)esp_wifi_clear_ap_list();
        portENTER_CRITICAL(&scan_mux);
        memcpy(ssids, next.ssids, sizeof(ssids));
        memcpy(ssid_lengths, next.lengths, sizeof(ssid_lengths));
        ssid_count = next.count;
        scan_running = false;
        scan_done = false;
        scan_ready = true;
        portEXIT_CRITICAL(&scan_mux);
    }

    void pollDns() {
        if (dns_socket < 0) return;
        uint8_t packet[512] = {};
        sockaddr_in peer = {};
        socklen_t size = sizeof(peer);
        const int length = recvfrom(dns_socket, packet, sizeof(packet), MSG_DONTWAIT,
            reinterpret_cast<sockaddr *>(&peer), &size);
        if (length <= 0 || peer.sin_family != AF_INET || !apClient(peer.sin_addr.s_addr)) return;
        const IPAddress address = WiFi.softAPIP();
        const uint8_t ip[4] = {address[0], address[1], address[2], address[3]};
        const size_t written = captiveDnsReply(packet, static_cast<size_t>(length), ip, packet, sizeof(packet));
        if (written != 0) (void)sendto(dns_socket, packet, written, MSG_DONTWAIT,
            reinterpret_cast<sockaddr *>(&peer), size);
    }

    static esp_err_t sendNetworks(httpd_req_t *request, const ScanSnapshot &snapshot, bool scanning) {
        (void)httpd_resp_set_type(request, "application/json");
        const char *prefix = scanning ? "{\"scanning\":true,\"ssids\":[" : "{\"scanning\":false,\"ssids\":[";
        esp_err_t result = httpd_resp_send_chunk(request, prefix, strlen(prefix));
        for (size_t i = 0; result == ESP_OK && i < snapshot.count; ++i) {
            char item[68] = {};
            size_t used = 0;
            if (i != 0) item[used++] = ',';
            item[used++] = '"';
            encodeHex(snapshot.ssids[i], snapshot.lengths[i], item + used);
            used += snapshot.lengths[i] * 2;
            item[used++] = '"';
            result = httpd_resp_send_chunk(request, item, used);
        }
        if (result == ESP_OK) result = httpd_resp_send_chunk(request, "]}", 2);
        if (result == ESP_OK) result = httpd_resp_send_chunk(request, nullptr, 0);
        return result;
    }

    static esp_err_t networksHandler(httpd_req_t *request) {
        Impl *self = from(request);
        setSecurityHeaders(request);
        uint8_t token[32] = {};
        const bool accepted = self != nullptr && self->tokenFrom(request, token) &&
            self->session.authorize(client(request), token, requestNowMs()) == WifiSetupRequestStatus::Accepted;
        CryptoProvider::secureZero(token, sizeof(token));
        if (!accepted) return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        char query[32] = {};
        const bool refresh = httpd_req_get_url_query_str(request, query, sizeof(query)) == ESP_OK &&
            strcmp(query, "refresh=1") == 0;
        const auto status = self->session.status();
        const uint64_t now = requestNowMs();
        ScanSnapshot snapshot = {};
        portENTER_CRITICAL(&self->scan_mux);
        if ((status == WifiSetupSessionStatus::Open || status == WifiSetupSessionStatus::Failed) &&
            !self->scan_running && !self->scan_requested &&
            (!self->scan_ready || (refresh && now - self->scan_started_ms >= 5000))) self->scan_requested = true;
        const bool scanning = self->scan_requested || self->scan_running;
        memcpy(snapshot.ssids, self->ssids, sizeof(snapshot.ssids));
        memcpy(snapshot.lengths, self->ssid_lengths, sizeof(snapshot.lengths));
        snapshot.count = self->ssid_count;
        portEXIT_CRITICAL(&self->scan_mux);
        // Socket writes run outside the scan lock using one consistent copy.
        return sendNetworks(request, snapshot, scanning);
    }

    static esp_err_t redirectHandler(httpd_req_t *request) {
        if (!client(request)) return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        setSecurityHeaders(request);
        (void)httpd_resp_set_status(request, "302 Found");
        (void)httpd_resp_set_hdr(request, "Location", "http://192.168.4.1/");
        return httpd_resp_sendstr(request, "Open http://192.168.4.1/");
    }

    bool tokenFrom(httpd_req_t *request, uint8_t token[32]) {
        char encoded[65] = {};
        const size_t length = httpd_req_get_hdr_value_len(
            request, kTokenHeader);
        uint8_t decoded_length = 0;
        const bool valid = length == 64 &&
            httpd_req_get_hdr_value_str(
                request, kTokenHeader, encoded, sizeof(encoded)) == ESP_OK &&
            decodeHex(encoded, token, 32, decoded_length) &&
            decoded_length == 32;
        CryptoProvider::secureZero(encoded, sizeof(encoded));
        if (!valid) CryptoProvider::secureZero(token, 32);
        return valid;
    }

    static esp_err_t pageHandler(httpd_req_t *request) {
        if (!client(request)) return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        setSecurityHeaders(request);
        (void)httpd_resp_set_type(request, "text/html; charset=utf-8");
        return httpd_resp_send(request, kSetupPage, HTTPD_RESP_USE_STRLEN);
    }

    static esp_err_t sessionHandler(httpd_req_t *request) {
        Impl *self = from(request);
        setSecurityHeaders(request);
        WifiSetupRequestStatus claim_status =
            WifiSetupRequestStatus::InvalidArgument;
        uint8_t token[32] = {};
        if (self != nullptr) {
            claim_status = self->session.claimClient(
                client(request), requestNowMs(), token);
        }
        if (claim_status != WifiSetupRequestStatus::Accepted) {
#if defined(RANGELINK_INTEGRATION)
            switch (claim_status) {
                case WifiSetupRequestStatus::WindowClosed:
                    Serial.println(
                        "[RANGELINK][INTEGRATION] HTTPS session window closed");
                    break;
                case WifiSetupRequestStatus::ClientMismatch:
                    Serial.println(
                        "[RANGELINK][INTEGRATION] HTTPS session client mismatch");
                    break;
                case WifiSetupRequestStatus::InvalidArgument:
                    Serial.println(
                        "[RANGELINK][INTEGRATION] HTTPS session client invalid");
                    break;
                default:
                    Serial.println(
                        "[RANGELINK][INTEGRATION] HTTPS session rejected");
                    break;
            }
#endif
            return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        }
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] HTTPS session accepted");
#endif
        char token_hex[65] = {};
        char board_hex[33] = {};
#if !defined(RANGELINK_INTEGRATION)
        (void)httpd_resp_set_hdr(request, "X-RangeLink-Controller-Claim-Required",
            self->controller_claim_required ? "1" : "0");
#endif
        encodeHex(token, sizeof(token), token_hex);
        encodeHex(self->board_id.bytes, 16, board_hex);
        char response[160] = {};
        const int written = snprintf(
            response, sizeof(response),
            "{\"schema\":1,\"boardId\":\"%s\",\"csrf\":\"%s\"}",
            board_hex, token_hex);
        CryptoProvider::secureZero(token, sizeof(token));
        CryptoProvider::secureZero(token_hex, sizeof(token_hex));
        (void)httpd_resp_set_type(request, "application/json");
        return written > 0 && static_cast<size_t>(written) < sizeof(response)
            ? httpd_resp_send(request, response, written)
            : httpd_resp_send_err(
                request, HTTPD_500_INTERNAL_SERVER_ERROR, "internal");
    }

    static esp_err_t statusHandler(httpd_req_t *request) {
        Impl *self = from(request);
        setSecurityHeaders(request);
        uint8_t token[32] = {};
        WifiSetupSessionSnapshot snapshot = {};
        const bool accepted = self != nullptr && self->tokenFrom(request, token) &&
            self->session.readStatus(
                client(request), token, requestNowMs(), snapshot) ==
                WifiSetupRequestStatus::Accepted;
        CryptoProvider::secureZero(token, sizeof(token));
        if (!accepted) {
            return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        }
        char response[112] = {};
        const int written = snprintf(
            response, sizeof(response),
            "{\"schema\":1,\"status\":\"%s\",\"failure\":\"%s\"}",
            statusName(snapshot.status),
            failureName(snapshot.failure));
        (void)httpd_resp_set_type(request, "application/json");
        return written > 0 && static_cast<size_t>(written) < sizeof(response)
            ? httpd_resp_send(request, response, written)
            : httpd_resp_send_err(
                request, HTTPD_500_INTERNAL_SERVER_ERROR, "internal");
    }

    static esp_err_t wifiHandler(httpd_req_t *request) {
        Impl *self = from(request);
        setSecurityHeaders(request);
        uint8_t token[32] = {};
        if (self == nullptr || self->sink == nullptr ||
            !self->tokenFrom(request, token) || request->content_len == 0 ||
            request->content_len > kMaximumRequestBodyBytes) {
            CryptoProvider::secureZero(token, sizeof(token));
            return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, "invalid");
        }
        char body[kMaximumRequestBodyBytes + 1] = {};
        size_t received = 0;
        while (received < request->content_len) {
            const int count = httpd_req_recv(
                request, body + received, request->content_len - received);
            if (count <= 0) {
                CryptoProvider::secureZero(token, sizeof(token));
                CryptoProvider::secureZero(body, sizeof(body));
                return httpd_resp_send_err(
                    request, HTTPD_400_BAD_REQUEST, "invalid");
            }
            received += static_cast<size_t>(count);
        }
        char ssid_hex[65] = {};
        char psk_hex[129] = {};
        WifiSetupSubmission submission = {};
        const bool parsed = httpd_query_key_value(
                body, "ssid", ssid_hex, sizeof(ssid_hex)) == ESP_OK &&
            httpd_query_key_value(
                body, "psk", psk_hex, sizeof(psk_hex)) == ESP_OK &&
            decodeHex(ssid_hex, submission.ssid, sizeof(submission.ssid),
                      submission.ssid_length) &&
            decodeHex(psk_hex, submission.psk, sizeof(submission.psk),
                      submission.psk_length);
        const WifiSetupRequestStatus status = parsed
            ? self->session.submit(
                client(request), token, submission, requestNowMs())
            : WifiSetupRequestStatus::InvalidArgument;
        const bool queued = status == WifiSetupRequestStatus::Accepted &&
            self->sink->acceptSoftApCredentials(submission);
        if (!queued && status == WifiSetupRequestStatus::Accepted) {
            self->session.markFailure(WifiCredentialFailure::InternalRetry);
        }
        CryptoProvider::secureZero(token, sizeof(token));
        CryptoProvider::secureZero(body, sizeof(body));
        CryptoProvider::secureZero(ssid_hex, sizeof(ssid_hex));
        CryptoProvider::secureZero(psk_hex, sizeof(psk_hex));
        CryptoProvider::secureZero(&submission, sizeof(submission));
        (void)httpd_resp_set_type(request, "application/json");
        if (queued) return httpd_resp_sendstr(request, "{\"accepted\":true}");
        if (status == WifiSetupRequestStatus::RateLimited) {
            (void)httpd_resp_set_status(request, "429 Too Many Requests");
            return httpd_resp_sendstr(request, "rate limited");
        }
        if (status == WifiSetupRequestStatus::AuthenticationFailure ||
            status == WifiSetupRequestStatus::ClientMismatch) {
            return httpd_resp_send_err(request, HTTPD_403_FORBIDDEN, "forbidden");
        }
        return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, "invalid");
    }
};

WifiSoftApSetupService::WifiSoftApSetupService() : impl_(nullptr) {}
WifiSoftApSetupService::~WifiSoftApSetupService() { stop(); }

bool WifiSoftApSetupService::begin(
    const PersistentState &state,
    WifiSetupSecretStore &,
    WifiSetupCredentialSink &sink,
    uint64_t now_ms,
    uint64_t duration_ms
) {
    stop();
    if (impl_ != nullptr) return false;
    void *storage = heap_caps_aligned_alloc(
        alignof(Impl), sizeof(Impl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) return false;
    impl_ = new (storage) Impl();
    impl_->sink = &sink;
    // HTTP handlers read only this immutable public snapshot, never the
    // PersistentState being committed/restored by the main owner task.
    impl_->board_id = state.provisioning.board_id;
    impl_->controller_claim_required = !state.pairing.pairing_provisioned;
    uint8_t token[kWifiSetupSessionTokenBytes] = {};
    char service_name[32] = {};
    const int service_length = snprintf(
        service_name, sizeof(service_name), "RL-SETUP-%02X%02X%02X",
        state.provisioning.board_id.bytes[13],
        state.provisioning.board_id.bytes[14],
        state.provisioning.board_id.bytes[15]);
    const bool material_ready =
        state.provisioning.board_identity_provisioned &&
        state.provisioning.tls_identity_provisioned &&
        CryptoProvider::randomBytes(token, sizeof(token)) == CryptoStatus::Ok &&
        impl_->session.open(now_ms, duration_ms, token) && service_length > 0 &&
        static_cast<size_t>(service_length) < sizeof(service_name);
    if (!material_ready || !WiFi.mode(WIFI_AP_STA)) {
        CryptoProvider::secureZero(token, sizeof(token));
        stop();
        return false;
    }
    // AP_STA mode is already an externally observable owner even if the
    // following AP configuration fails. Mark it before softAP() so every
    // partial-start path disables AP mode while preserving STA mode.
    impl_->ap_started = true;
    const IPAddress setup_address(192, 168, 4, 1);
    // Arduino's fifth argument is the DHCP-offered DNS server; the fourth
    // argument is the first client lease. Keep the fallback URL deterministic.
    if (!WiFi.softAPConfig(setup_address, setup_address, IPAddress(255, 255, 255, 0),
            IPAddress(192, 168, 4, 2), setup_address)) {
        CryptoProvider::secureZero(token, sizeof(token));
        stop();
        return false;
    }
    if (!WiFi.softAP(
            service_name, nullptr, 1, false, 1)) {
        CryptoProvider::secureZero(token, sizeof(token));
        stop();
        return false;
    }
    wifi_config_t ap = {};
    const bool ap_configured = esp_wifi_get_config(WIFI_IF_AP, &ap) == ESP_OK;
    if (ap_configured) {
        // The physical setup window uses an open, single-client network.
        // Clear a password retained from an earlier protected AP configuration.
        memset(ap.ap.password, 0, sizeof(ap.ap.password));
        ap.ap.authmode = WIFI_AUTH_OPEN;
        ap.ap.max_connection = 1;
        ap.ap.pmf_cfg.capable = false;
        ap.ap.pmf_cfg.required = false;
    }
    const bool ap_committed = ap_configured &&
        esp_wifi_set_config(WIFI_IF_AP, &ap) == ESP_OK;
    CryptoProvider::secureZero(&ap, sizeof(ap));
    CryptoProvider::secureZero(token, sizeof(token));
    if (!ap_committed) {
        stop();
        return false;
    }
    if (esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_SCAN_DONE,
            Impl::scanFinished, impl_, &impl_->scan_handler) != ESP_OK) {
        stop();
        return false;
    }
    httpd_ssl_config_t configuration = HTTPD_SSL_CONFIG_DEFAULT();
    configuration.httpd.max_open_sockets = 1;
    configuration.httpd.lru_purge_enable = true;
    configuration.servercert = state.provisioning.tls_certificate_der;
    configuration.servercert_len = state.provisioning.tls_certificate_length;
    configuration.prvtkey_pem = state.provisioning.tls_private_key_der;
    configuration.prvtkey_len = state.provisioning.tls_private_key_length;
    if (httpd_ssl_start(&impl_->server, &configuration) != ESP_OK) {
        stop();
        return false;
    }
    const httpd_uri_t routes[] = {
        {.uri = "/", .method = HTTP_GET, .handler = Impl::pageHandler,
         .user_ctx = impl_},
        {.uri = "/v1/session", .method = HTTP_GET,
         .handler = Impl::sessionHandler, .user_ctx = impl_},
        {.uri = "/v1/status", .method = HTTP_GET,
         .handler = Impl::statusHandler, .user_ctx = impl_},
        {.uri = "/v1/networks", .method = HTTP_GET,
         .handler = Impl::networksHandler, .user_ctx = impl_},
        {.uri = "/v1/wifi", .method = HTTP_POST,
         .handler = Impl::wifiHandler, .user_ctx = impl_},
    };
    for (const httpd_uri_t &route : routes) {
        if (httpd_register_uri_handler(impl_->server, &route) != ESP_OK) {
            stop();
            return false;
        }
    }
    // The browser uses the temporary open physical AP. The app still verifies
    // pinned HTTPS. HTTP never accepts a station-LAN peer.
    httpd_config_t browser = HTTPD_DEFAULT_CONFIG();
    browser.server_port = 80;
    browser.ctrl_port = configuration.httpd.ctrl_port + 1;
    browser.max_open_sockets = 1;
    browser.lru_purge_enable = true;
    browser.uri_match_fn = httpd_uri_match_wildcard;
    if (httpd_start(&impl_->browser_server, &browser) != ESP_OK) { stop(); return false; }
    for (const httpd_uri_t &route : routes) {
        if (httpd_register_uri_handler(impl_->browser_server, &route) != ESP_OK) { stop(); return false; }
    }
    const httpd_uri_t captive = {.uri = "/*", .method = HTTP_GET,
        .handler = Impl::redirectHandler, .user_ctx = impl_};
    if (httpd_register_uri_handler(impl_->browser_server, &captive) != ESP_OK) { stop(); return false; }
    impl_->dns_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in dns = {};
    dns.sin_family = AF_INET;
    dns.sin_port = htons(53);
    dns.sin_addr.s_addr = static_cast<uint32_t>(WiFi.softAPIP());
    if (impl_->dns_socket < 0 ||
        fcntl(impl_->dns_socket, F_SETFL, O_NONBLOCK) < 0 ||
        bind(impl_->dns_socket, reinterpret_cast<sockaddr *>(&dns), sizeof(dns)) != 0) {
        stop(); return false;
    }
    return true;
}

void WifiSoftApSetupService::loop(uint64_t now_ms) {
    if (impl_ == nullptr) return;
    impl_->session.expire(now_ms);
    if (!impl_->session.active(now_ms)) { stop(); return; }
    impl_->pollScan(now_ms);
    impl_->pollDns();
}

void WifiSoftApSetupService::markFailure(WifiCredentialFailure failure) {
    if (impl_ != nullptr) impl_->session.markFailure(failure);
}

void WifiSoftApSetupService::markConnected() {
    if (impl_ != nullptr) impl_->session.markConnected();
}

void WifiSoftApSetupService::stop() {
    if (impl_ == nullptr) return;
    if (impl_->browser_server != nullptr) {
        (void)httpd_stop(impl_->browser_server);
        impl_->browser_server = nullptr;
    }
    if (impl_->dns_socket >= 0) { close(impl_->dns_socket); impl_->dns_socket = -1; }
    if (impl_->server != nullptr) {
        (void)httpd_ssl_stop(impl_->server);
        impl_->server = nullptr;
    }
    impl_->stopScan();
    if (impl_->scan_handler != nullptr) {
        ESP_ERROR_CHECK(esp_event_handler_instance_unregister(
            WIFI_EVENT, WIFI_EVENT_SCAN_DONE, impl_->scan_handler));
        impl_->scan_handler = nullptr;
    }
    if (impl_->ap_started) {
        // Keep the owner live for a later loop retry if teardown cannot run.
        if (!stopAccessPointSafely()) return;
        impl_->ap_started = false;
    }
    impl_->session.close();
    impl_->~Impl();
    heap_caps_free(impl_);
    impl_ = nullptr;
}

bool WifiSoftApSetupService::active() const { return impl_ != nullptr; }

} // namespace production
} // namespace rangelink

#endif
