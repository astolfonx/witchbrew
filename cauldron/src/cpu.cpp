#include "cpu.hpp"

#include "memory.hpp"

namespace cauldron {

CpuBackend::CpuBackend(MemorySpace& mem) : mem_(mem) {}

const char* CpuBackend::name() const {
#if defined(CAULDRON_HAS_UNICORN)
    return "unicorn-aarch64";
#else
    return "stub-aarch64";
#endif
}

CpuRunResult CpuBackend::run(uint64_t max_steps) {
    CpuRunResult res;

#if defined(CAULDRON_HAS_UNICORN)
    // Future integration point: map MemorySpace regions into uc_engine,
    // install UC_HOOK_INTR for SVC dispatch, and call uc_emu_start.
    res.reason = CpuStopReason::BackendUnavailable;
    res.message = "Unicorn backend stub: wire uc_engine hooks in cpu.cpp";
    return res;
#else
    // Minimal AArch64 decoder for runtime bring-up without external JIT deps.
    // Recognizes:
    //   - NOP        (0xD503201F)
    //   - SVC #imm16 (0xD4000001 | (imm16 << 5))
    //   - BRK #imm16 (0xD4200000 | (imm16 << 5))
    //   - RET        (0xD65F03C0)
    //   - HLT #imm16 (0xD4400000 | (imm16 << 5))
    for (uint64_t i = 0; i < max_steps; ++i) {
        uint32_t insn = 0;
        if (!mem_.read(state_.pc, &insn, sizeof(insn))) {
            res.reason = CpuStopReason::MemoryFault;
            res.fault_addr = state_.pc;
            res.steps = i;
            res.message = "instruction fetch failed";
            return res;
        }

        const uint64_t next_pc = state_.pc + 4;
        if (insn == 0xD503201Fu) {
            state_.pc = next_pc;
        } else if ((insn & 0xFFE0001Fu) == 0xD4000001u) {
            const uint32_t svc_id = (insn >> 5) & 0xFFFFu;
            state_.pc = next_pc;
            if (on_svc_ && !on_svc_(svc_id, state_)) {
                res.reason = CpuStopReason::Exited;
                res.steps = i + 1;
                res.message = "guest terminated via SVC";
                return res;
            }
        } else if (insn == 0xD65F03C0u) {
            state_.pc = state_.x[30];
            if (state_.pc == 0) {
                res.reason = CpuStopReason::Exited;
                res.steps = i + 1;
                res.message = "returned from entry point";
                return res;
            }
        } else if ((insn & 0xFFE0001Fu) == 0xD4200000u || (insn & 0xFFE0001Fu) == 0xD4400000u) {
            res.reason = CpuStopReason::Exited;
            res.steps = i + 1;
            res.opcode = insn;
            res.message = "guest executed BRK/HLT";
            return res;
        } else {
            res.reason = CpuStopReason::UnimplementedInstruction;
            res.steps = i;
            res.fault_addr = state_.pc;
            res.opcode = insn;
            res.message = "stub-aarch64 backend does not execute this instruction yet; "
                          "build with Unicorn or Dynarmic for full AArch64 execution";
            return res;
        }
    }

    res.reason = CpuStopReason::StepLimit;
    res.steps = max_steps;
    res.message = "reached step limit";
    return res;
#endif
}

}  // namespace cauldron
