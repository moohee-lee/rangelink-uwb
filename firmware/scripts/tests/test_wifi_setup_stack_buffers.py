"""Execute the actual small-buffer scan/HTTP adapters with deterministic SDK I/O."""
from pathlib import Path
import json
import re
import subprocess
import tempfile
import unittest

SETUP = Path(__file__).resolve().parents[3] / "firmware/lib/rangelink_production/src/platform_wifi_setup_service.cpp"


def block(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 0
    tokens = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/|[{}]'
    for match in re.finditer(tokens, source[opening:], re.DOTALL):
        if match.group() == "{":
            depth += 1
        elif match.group() == "}":
            depth -= 1
            if depth == 0:
                return source[start:opening + match.end()]
    raise AssertionError("unterminated C++ block")


class WifiSetupStackBuffersTest(unittest.TestCase):
    def test_scan_cleanup_deduplication_and_chunked_snapshot(self):
        source = SETUP.read_text()
        snapshot = block(source, "struct ScanSnapshot") + ";"
        encode = block(source, "void encodeHex(")
        send = block(source, "static esp_err_t sendNetworks(")
        stop = block(source, "void stopScan()")
        scan = block(source, "void pollScan(")
        harness = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
using esp_err_t = int;
constexpr int ESP_OK=0, WIFI_SCAN_TYPE_ACTIVE=1;
int locks=0, stopped=0, cleared=0, cursor=0, fail_at=-1;
#define portENTER_CRITICAL(m) (++locks)
#define portEXIT_CRITICAL(m) (--locks)
enum class WifiSetupSessionStatus {Open, Failed, Closed};
struct Session { WifiSetupSessionStatus status() {return WifiSetupSessionStatus::Open;} };
struct wifi_ap_record_t { uint8_t ssid[33]; };
struct wifi_scan_config_t {int scan_type; struct {struct {int max;} active;} scan_time;};
std::vector<wifi_ap_record_t> records;
int esp_wifi_scan_start(wifi_scan_config_t*,bool) {assert(!locks);return ESP_OK;}
int esp_wifi_scan_stop() {assert(!locks);++stopped;return ESP_OK;}
int esp_wifi_clear_ap_list() {assert(!locks);++cleared;records.clear();return ESP_OK;}
int esp_wifi_scan_get_ap_num(uint16_t *n) {assert(!locks);*n=records.size();return ESP_OK;}
int esp_wifi_scan_get_ap_record(wifi_ap_record_t *r) {
 assert(!locks);if(cursor==fail_at || cursor>=int(records.size()))return -1;
 *r=records[cursor++];return ESP_OK;
}
struct httpd_req_t {std::string body;int calls=0,fail=-1,ended=0;};
int httpd_resp_set_type(httpd_req_t*,const char *s) {assert(!strcmp(s,"application/json"));return 0;}
int httpd_resp_send_chunk(httpd_req_t *r,const char *p,size_t n) {
 assert(!locks);if(++r->calls==r->fail)return -1;
 if(n)r->body.append(p,n);else{assert(p==nullptr);++r->ended;}return 0;
}
'''
        harness += snapshot + "\n" + encode + "\n" + send
        harness += "\nstruct Adapter {\n" + r'''
Session session;
int scan_mux=0;
bool scan_requested=false,scan_running=true,scan_ready=false,scan_done=true;
uint64_t scan_started_ms=0;
uint8_t ssids[16][32]{},ssid_lengths[16]{},ssid_count=0;
'''+ stop + scan + r'''
};
int main() {
 for(int i=0;i<18;++i){wifi_ap_record_t r{};memset(r.ssid,'A'+i,32);records.push_back(r);}
 records[1]=records[0];memset(records[2].ssid,0,33);
 Adapter a;a.pollScan(1);
 assert(cursor==16 && cleared==1 && a.ssid_count==14 && a.scan_ready && !a.scan_running);
 assert(a.ssid_lengths[0]==32 && a.ssids[1][0]=='D' && a.ssids[13][0]=='P');
 records.resize(8);cursor=0;fail_at=3;cleared=0;
 a.scan_running=true;a.scan_done=true;a.pollScan(2);
 assert(cleared==1 && a.ssid_count==0 && a.scan_ready && !a.scan_running);
 cursor=0;fail_at=-1;cleared=0;stopped=0;a.scan_running=true;a.scan_done=false;
 a.pollScan(10001);assert(cursor==0 && cleared==1 && stopped==1 && a.ssid_count==0);
 ScanSnapshot s{};s.count=16;
 for(int i=0;i<16;++i){s.lengths[i]=32;memset(s.ssids[i],0xf0+i,32);}
 httpd_req_t r;assert(sendNetworks(&r,s,false)==0 && r.ended==1 && r.calls==19);
 std::cout<<r.body<<"\n";
 httpd_req_t empty;ScanSnapshot zero{};
 assert(sendNetworks(&empty,zero,true)==0 && empty.ended==1);
 std::cout<<empty.body<<"\n";
 httpd_req_t failed;failed.fail=3;
 assert(sendNetworks(&failed,s,false)==-1 && failed.calls==3 && failed.ended==0);
 assert(locks==0);
}
'''
        with tempfile.TemporaryDirectory(prefix="rangelink-wifi-stack-") as directory:
            path = Path(directory)
            (path / "adapter.cpp").write_text(harness)
            compiled = subprocess.run(["c++", "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined",
                            str(path / "adapter.cpp"), "-o", str(path / "adapter")], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(path / "adapter")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        full, empty = map(json.loads, result.stdout.splitlines())
        self.assertEqual(full, {"scanning": False, "ssids": [bytes([0xf0 + i] * 32).hex() for i in range(16)]})
        self.assertEqual(empty, {"scanning": True, "ssids": []})


if __name__ == "__main__":
    unittest.main()
