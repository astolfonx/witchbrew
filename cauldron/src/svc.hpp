#pragma once

#include <cstdint>

namespace cauldron {

class Console;
class MemorySpace;
struct CpuState;

// Minimal Horizon OS SVC dispatcher for Witchbrew bring-up.
class SvcDispatcher {
public:
    SvcDispatcher(MemorySpace& mem, Console& console);

    void set_trace(bool enabled) { trace_ = enabled; }
    bool trace() const { return trace_; }

    // Dispatches SVC #id. Returns true to continue execution, false to stop.
    bool dispatch(uint32_t svc_id, CpuState& state);

private:
    MemorySpace& mem_;
    Console& console_;
    bool trace_ = false;
    uint32_t thread_priority_ = 0x2C;
    uint64_t ticks_ = 0;
};

}  // namespace cauldron
