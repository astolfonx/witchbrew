#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>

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
    bool handle_ipc(CpuState& state, uint64_t buf_addr);

    MemorySpace& mem_;
    Console& console_;
    bool trace_ = false;
    uint32_t thread_priority_ = 0x2C;
    uint32_t next_handle_ = 0x100;
    uint32_t next_object_id_ = 2;
    uint64_t ticks_ = 0;
    std::unordered_set<uint32_t> domain_handles_;
    std::unordered_map<uint32_t, std::string> service_names_;
    std::unordered_map<uint32_t, std::string> session_roles_;
    std::unordered_set<uint32_t> shared_memory_handles_;
};

}  // namespace cauldron
