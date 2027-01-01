// What the engine's faults and raw syscalls mean here. The entry and the
// layout of the context are exception_entry.s's.
#include "witchbrew.h"

typedef struct {
    uint64_t x[30];  // x29 is the frame pointer
    uint64_t lr, sp, pc;
    uint32_t pstate, esr;
    uint64_t far, type;
    __uint128_t q[32];
    uint64_t fpcr, fpsr;
} ExceptionContext;

_Static_assert(offsetof(ExceptionContext, lr) == 0xF0, "exception_entry.s CTX_LR");
_Static_assert(offsetof(ExceptionContext, far) == 0x110, "exception_entry.s CTX_FAR");
_Static_assert(offsetof(ExceptionContext, q) == 0x120, "exception_entry.s CTX_Q");
_Static_assert(sizeof(ExceptionContext) == 0x330, "exception_entry.s CTX_SIZE");

bool exception_saw_blank_svc;

enum { EC_SVC64 = 0x15, EC_SYS64 = 0x18, EC_IABT = 0x20, EC_DABT = 0x24 };

static void report(const ExceptionContext* c) {
    char at[96], from[96];
    describe_address(c->pc, at, sizeof at);
    describe_address(c->lr, from, sizeof from);
    logf_("*** exception %#llx, esr %#x, far %#llx, thread %d", (unsigned long long)c->type, c->esr,
          (unsigned long long)c->far, guest_tid());
    logf_("    pc %s", at);
    logf_("    lr %s", from);
    for (int i = 0; i < 28; i += 4)
        logf_("    x%-2d %016llx %016llx %016llx %016llx", i, (unsigned long long)c->x[i],
              (unsigned long long)c->x[i + 1], (unsigned long long)c->x[i + 2], (unsigned long long)c->x[i + 3]);
    logf_("    x28 %016llx fp %016llx sp %016llx", (unsigned long long)c->x[28], (unsigned long long)c->x[29],
          (unsigned long long)c->sp);
    uint64_t fp = c->x[29];
    for (int i = 0; i < 24 && fp && !(fp & 7); i++) {
        MemoryInfo mi;
        u32 pi;
        if (R_FAILED(svcQueryMemory(&mi, &pi, fp)) || !(mi.perm & Perm_R) || fp + 16 > mi.addr + mi.size) break;
        uint64_t next = ((uint64_t*)fp)[0], ret = ((uint64_t*)fp)[1];
        if (!ret) break;
        describe_address(ret, at, sizeof at);
        logf_("    #%d %s", i, at);
        if (next <= fp) break;
        fp = next;
    }
}

void guest_exception(ExceptionContext* c) {
    uint32_t ec = c->esr >> 26;
    if (ec == EC_DABT) {
        bool write = (c->esr >> 6 & 1) && !(c->esr >> 8 & 1);  // WnR, less cache maintenance
        if (vmem_fault(c->far, write ? 2 : 1)) return;
    } else if (ec == EC_IABT) {
        if (vmem_fault(c->far, 4)) return;
    } else if (ec == EC_SYS64) {
        // EC 0x18 is a trapped AArch64 system instruction. Horizon can
        // disable CNTVCT_EL0 at EL0; ISS carries its S3_3_C14_C0_2 encoding.
        // svcGetSystemTick is Horizon's CNTPCT-based monotonic clock (there
        // is no virtual-counter offset), and does not itself read CNTVCT.
        uint32_t iss = c->esr & 0x1FFFFFF;
        uint32_t op0 = (iss >> 20) & 3, op1 = (iss >> 14) & 7;
        uint32_t op2 = (iss >> 17) & 7, crn = (iss >> 10) & 0xF;
        uint32_t crm = (iss >> 1) & 0xF;
        if (op0 == 3 && op1 == 3 && op2 == 2 && crn == 14 && crm == 0 && (iss & 1)) {
            unsigned rt = (iss >> 5) & 0x1F;
            uint64_t tick = svcGetSystemTick();
            if (rt < 30) c->x[rt] = tick;
            else if (rt == 30) c->lr = tick;  // x30 is saved separately as lr.
            // Rt == 31 is xzr: the read has no destination to update.
            c->pc += 4;
            return;
        }
    } else if (ec == EC_SVC64 && !(c->esr & 0xFFFF)) {
        // `svc #0`, Linux's own. The kernel leaves pc on the instruction.
        //
        // Atmosphere's SvcHandler64 zeroes x8-x17 before raising this, so the
        // number is gone unless switch/kernel's patch is applied. x8 cannot
        // honestly be 0 here (io_setup), so 0 means it was lost. The answer is
        // then ENOSYS: the true one, since no call was made.
        int64_t r = -38;
        if (c->x[8]) {
            r = guest_syscall(c->x[8], c->x);
        } else if (!exception_saw_blank_svc) {
            exception_saw_blank_svc = true;
            char at[96];
            describe_address(c->pc, at, sizeof at);
            logf_("svc #0 at %s arrived without its number: this kernel erases x8. ENOSYS. "
                  "See switch/kernel/README.md", at);
        }
        c->x[0] = (uint64_t)r;
        c->pc += 4;
        return;
    }
    report(c);
    fatal_("Witchbrew stopped on the exception above.");
}
