"""Run the actual GATT record dispatcher against a retained physical connection."""
import pathlib
import subprocess
import tempfile
import unittest

from test_platform_ble_lifecycle import BLE_SOURCE, function_block


class PlatformBleReauthenticationTests(unittest.TestCase):
    def test_resubscribed_link_retires_authority_before_a_fresh_handshake(self):
        function = function_block(
            BLE_SOURCE.read_text(), "ProductionBleGattServer::processCompleteRecord("
        ).replace("ProductionBleGattServer::", "CompleteRecordStatus ", 1)
        arguments = "index, monotonic, epoch" if "monotonic_ms" in function else "index, epoch"
        harness = r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>
using std::size_t;
#define portENTER_CRITICAL(x) ((void)(x))
#define portEXIT_CRITICAL(x) ((void)(x))
namespace protocol { enum class MessageType : uint16_t {
    ClientHello=1, ClientFinish=3, BoardIdentityRequest=16 }; }
namespace core { bool fixedBytesAreZero(uint32_t value) { return value==0; } }
enum class WireStatus { Ok };
enum class BleHandshakeState { Idle, AwaitingClientFinish, Established, Failed };
enum class BleHandshakeStatus { Ok, ExactDuplicate, InvalidRecord };
enum class BleApplicationStatus { Ok, HandshakeRequired };
constexpr size_t kProductionGattOutboundRecordBytes=128;
constexpr uint64_t kPreAuthenticationDeadlineMs=15000;
struct RecordHeader { uint16_t message_type=1, flags=0; uint64_t sequence=0; uint32_t request_id=1; };
RecordHeader incoming;
bool reject_hello=false;
std::vector<int> order;
bool memory_available=true;
struct ScopedBleRuntimeMemoryLease { bool valid() const { return memory_available; } };
void check(bool condition, const char *message) {
    if (!condition) { std::fprintf(stderr, "%s\n", message); std::exit(1); }
}
WireStatus parseRecordHeader(const uint8_t*, size_t, RecordHeader &header, size_t&) {
    header=incoming; return WireStatus::Ok;
}
struct Handshake {
    BleHandshakeState value=BleHandshakeState::Established;
    bool keys=true, ranging=true;
    BleHandshakeState state() const { return value; }
    bool established(uint64_t) const { return value==BleHandshakeState::Established; }
    void reset() { order.push_back(2); keys=false; value=BleHandshakeState::Idle; }
    BleHandshakeStatus acceptClientHello(const uint8_t*,size_t,int,uint64_t,uint8_t*,size_t,size_t &length,int) {
        check(!keys && !ranging, "new handshake began before old keys and ranging were retired");
        order.push_back(5);
        if (reject_hello) { value=BleHandshakeState::Failed; return BleHandshakeStatus::InvalidRecord; }
        value=BleHandshakeState::AwaitingClientFinish; length=4; return BleHandshakeStatus::Ok;
    }
    BleHandshakeStatus acceptClientFinish(const uint8_t*,size_t,uint64_t,uint8_t*,size_t,size_t&,int) {
        return BleHandshakeStatus::InvalidRecord;
    }
};
struct RegistrationAccess { bool configured(){return false;} bool windowOpen(){return false;} };
struct Application {
    int disconnects=0, applications=0;
    RegistrationAccess *registrationAccess() { return nullptr; }
    int handshakeWorkspace() { return 0; }
    void disconnect(Handshake &handshake) {
        check(handshake.keys, "old channel binding was erased before its ranging retirement");
        order.push_back(1); ++disconnects; handshake.ranging=false;
    }
    template<class Connection> BleApplicationStatus process(Handshake&,Connection&,const uint8_t*,size_t,
        uint64_t,uint8_t*,size_t,size_t &length) {
        ++applications;
        if (incoming.flags!=1) return BleApplicationStatus::HandshakeRequired;
        length=4; return BleApplicationStatus::Ok;
    }
};
struct Reassembler {
    uint8_t data[32]={77};
    const uint8_t *record() { return data; }
    size_t recordLength() { return sizeof(data); }
};
struct Deadline {
    uint64_t at=0; int arms=0;
    void arm(uint64_t now,uint64_t duration) { order.push_back(4); at=now+duration; ++arms; }
};
struct Replay { bool live=true; void reset() { order.push_back(3); live=false; } };
struct Context {
    Handshake *handshake;
    explicit Context(Handshake *owner) : handshake(owner) {}
    Reassembler reassembler;
    Replay application_connection;
    Deadline authentication_deadline;
    bool handshake_restart_pending=true, tx_indications_enabled=true;
};
using ProductionGattConnectionContext=Context;
bool buildBoardIdentityResult(int,bool,const uint8_t*,size_t,uint8_t*,size_t,size_t&) { return false; }
struct Storage { uint8_t bytes[128]={}; void *data(){return bytes;} size_t size(){return sizeof(bytes);} };
struct Server {
    enum class CompleteRecordStatus { Started, Deferred, Failed };
    Handshake first, peer;
    Context context{&first};
    Context *connections_[1]={&context};
    struct State { int provisioning=0; } state;
    State *state_=&state;
    Application app;
    Application *application_=&app;
    int callback_mux_=0, outbound_record_owner_=-1;
    Storage outbound_record_storage_;
    bool acquireOutboundRecord(size_t) { outbound_record_owner_=0; return true; }
    void releaseOutboundRecord(size_t) { outbound_record_owner_=-1; }
    bool beginOutbound(size_t,size_t) { return true; }
''' + function + '''
    CompleteRecordStatus invoke(size_t index, uint64_t monotonic, uint64_t epoch) {
        (void)monotonic; return processCompleteRecord(''' + arguments + r''');
    }
};
int main() {
    const uint64_t now=UINT64_C(4294967296)+100;
    Server restarted;
    memory_available=false;
    check(restarted.invoke(0,now,123456)==Server::CompleteRecordStatus::Deferred,
          "renewal ECC pressure should defer one iteration without blocking recovery");
    check(order.empty() && restarted.outbound_record_owner_==-1 && restarted.first.ranging,
          "deferred recovery mutated authority or reserved a response buffer");
    memory_available=true;
    check(restarted.invoke(0,now,123456)==Server::CompleteRecordStatus::Started,
          "new ClientHello on a resubscribed physical link was rejected as old application traffic");
    check(order==std::vector<int>({1,2,3,4,5}), "retirement/authentication ordering is wrong");
    check(restarted.first.state()==BleHandshakeState::AwaitingClientFinish,
          "ClientHello granted authority before ClientFinish");
    check(!restarted.context.application_connection.live && restarted.context.reassembler.data[0]==77,
          "old replay cache survived or the incoming new hello was destroyed");
    check(restarted.peer.established(123456) && restarted.peer.ranging,
          "another phone was retired by this channel restart");
    check(restarted.context.authentication_deadline.at==now+kPreAuthenticationDeadlineMs,
          "new admission deadline lost its monotonic bound");
    check(!restarted.context.handshake_restart_pending, "restart request was not consumed");
    restarted.outbound_record_owner_=-1;
    restarted.context.handshake_restart_pending=true;
    check(restarted.invoke(0,now+1000,124456)==Server::CompleteRecordStatus::Failed,
          "an unauthenticated repeated hello restarted the handshake");
    check(restarted.context.authentication_deadline.arms==1,
          "unauthenticated resubscription extended the admission deadline");

    Server unsolicited; unsolicited.context.handshake_restart_pending=false;
    check(unsolicited.invoke(0,now,123456)==Server::CompleteRecordStatus::Failed,
          "plaintext hello without a transport resubscription was accepted");
    check(unsolicited.app.disconnects==0, "unsolicited plaintext reset the channel before rejection");
    for (int variant=0;variant<3;++variant) {
        incoming={};
        if (variant==0) incoming.flags=1;
        if (variant==1) incoming.sequence=1;
        if (variant==2) incoming.request_id=0;
        Server malformed;
        (void)malformed.invoke(0,now,123456);
        check(malformed.app.disconnects==0, "noncanonical hello crossed the restart boundary");
    }
    incoming={}; incoming.message_type=512;
    Server plaintext;
    check(plaintext.invoke(0,now,123456)==Server::CompleteRecordStatus::Failed,
          "plaintext application data was accepted after resubscription");
    check(plaintext.app.disconnects==0, "application input was mistaken for a fresh handshake");

    incoming={}; reject_hello=true;
    Server invalid_identity;
    check(invalid_identity.invoke(0,now,123456)==Server::CompleteRecordStatus::Failed,
          "invalid new identity was accepted");
    check(!invalid_identity.first.keys && !invalid_identity.first.ranging,
          "failed new authentication restored old authority");
}
'''
        with tempfile.TemporaryDirectory(prefix="rangelink-ble-restart-") as directory:
            root = pathlib.Path(directory)
            (root / "test.cpp").write_text(harness)
            compiled = subprocess.run(
                ["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", str(root / "test.cpp"), "-o", str(root / "test")],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(root / "test")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
