#include "rangelink_production/role1_cutover_boot_readback.h"

#include <stdio.h>

using namespace rangelink::production;

namespace {

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,        \
                    __LINE__, #condition);                                    \
            return false;                                                     \
        }                                                                     \
    } while (false)

bool testPreselectionMatrix() {
    CHECK(decideRole1CutoverBootPreselection(
              true, true, false, true, false) ==
          Role1CutoverBootPreselectionDecision::SelectRequired);
    CHECK(decideRole1CutoverBootPreselection(
              true, false, true, false, true) ==
          Role1CutoverBootPreselectionDecision::AlreadySelected);
    CHECK(decideRole1CutoverBootPreselection(
              true, false, true, true, false) ==
          Role1CutoverBootPreselectionDecision::Unsafe);
    CHECK(decideRole1CutoverBootPreselection(
              false, true, false, true, false) ==
          Role1CutoverBootPreselectionDecision::Unsafe);
    CHECK(decideRole1CutoverBootPreselection(
              true, true, true, true, true) ==
          Role1CutoverBootPreselectionDecision::Unsafe);
    CHECK(decideRole1CutoverBootPreselection(
              true, true, false, false, false) ==
          Role1CutoverBootPreselectionDecision::Unsafe);
    return true;
}

bool testPostSetReadbackMatrix() {
    CHECK(decideRole1CutoverBootApplyReadback(
              true, true, false, true, false, true) ==
          Role1CutoverBootApplyDecision::Applied);
    // False-but-applied is accepted only by exact physical readback.
    CHECK(decideRole1CutoverBootApplyReadback(
              false, true, false, true, false, true) ==
          Role1CutoverBootApplyDecision::Applied);
    CHECK(decideRole1CutoverBootApplyReadback(
              false, true, true, false, true, false) ==
          Role1CutoverBootApplyDecision::RetryableFailure);
    // Success without the promised physical effect is unsafe.
    CHECK(decideRole1CutoverBootApplyReadback(
              true, true, true, false, true, false) ==
          Role1CutoverBootApplyDecision::Unsafe);
    CHECK(decideRole1CutoverBootApplyReadback(
              true, true, false, true, true, false) ==
          Role1CutoverBootApplyDecision::Unsafe);
    CHECK(decideRole1CutoverBootApplyReadback(
              true, false, false, true, false, true) ==
          Role1CutoverBootApplyDecision::Unsafe);
    CHECK(decideRole1CutoverBootApplyReadback(
              false, true, false, false, false, false) ==
          Role1CutoverBootApplyDecision::Unsafe);
    return true;
}

} // namespace

bool testRole1CutoverBootReadbackMatrix() {
    return testPreselectionMatrix() && testPostSetReadbackMatrix();
}

#if defined(RANGELINK_CUTOVER_BOOT_READBACK_STANDALONE)
int main() {
    if (!testRole1CutoverBootReadbackMatrix()) return 1;
    printf("All Role-1 cutover boot readback tests passed.\n");
    return 0;
}
#endif
