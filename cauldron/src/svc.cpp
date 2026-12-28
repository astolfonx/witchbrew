#include "svc.hpp"

#include "console.hpp"
#include "cpu.hpp"
#include "memory.hpp"

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

namespace cauldron {

namespace {

constexpr uint32_t kResultSuccess = 0x0;
constexpr uint32_t kResultNotImplemented = 0x1E01;

// Horizon SVC numbers (AArch64).
constexpr uint32_t kSvcSetHeapSize = 0x01;
constexpr uint32_t kSvcSetMemoryPermission = 0x02;
constexpr uint32_t kSvcSetMemoryAttribute = 0x03;
constexpr uint32_t kSvcMapMemory = 0x04;
constexpr uint32_t kSvcUnmapMemory = 0x05;
constexpr uint32_t kSvcQueryMemory = 0x06;
constexpr uint32_t kSvcExitProcess = 0x07;
constexpr uint32_t kSvcCreateThread = 0x08;
constexpr uint32_t kSvcStartThread = 0x09;
constexpr uint32_t kSvcSleepThread = 0x0B;
constexpr uint32_t kSvcGetThreadPriority = 0x0C;
constexpr uint32_t kSvcSetThreadPriority = 0x0D;
constexpr uint32_t kSvcCloseHandle = 0x16;
constexpr uint32_t kSvcWaitSynchronization = 0x18;
constexpr uint32_t kSvcArbitrateLock = 0x1A;
constexpr uint32_t kSvcArbitrateUnlock = 0x1B;
constexpr uint32_t kSvcGetSystemTick = 0x1E;
constexpr uint32_t kSvcConnectToNamedPort = 0x1F;
constexpr uint32_t kSvcSendSyncRequest = 0x21;
constexpr uint32_t kSvcSendSyncRequestWithUserBuffer = 0x22;
constexpr uint32_t kSvcGetThreadId = 0x25;
constexpr uint32_t kSvcBreak = 0x26;
constexpr uint32_t kSvcOutputDebugString = 0x27;
constexpr uint32_t kSvcGetInfo = 0x29;
constexpr uint32_t kSvcMapProcessCodeMemory = 0x4B;
constexpr uint32_t kSvcUnmapProcessCodeMemory = 0x4C;

std::string hex64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

const char* svc_name(uint32_t id) {
    switch (id) {
        case kSvcSetHeapSize: return "SetHeapSize";
        case kSvcSetMemoryPermission: return "SetMemoryPermission";
        case kSvcSetMemoryAttribute: return "SetMemoryAttribute";
        case kSvcMapMemory: return "MapMemory";
        case kSvcUnmapMemory: return "UnmapMemory";
        case kSvcQueryMemory: return "QueryMemory";
        case kSvcExitProcess: return "ExitProcess";
        case kSvcCreateThread: return "CreateThread";
        case kSvcStartThread: return "StartThread";
        case kSvcSleepThread: return "SleepThread";
        case kSvcGetThreadPriority: return "GetThreadPriority";
        case kSvcSetThreadPriority: return "SetThreadPriority";
        case kSvcCloseHandle: return "CloseHandle";
        case kSvcWaitSynchronization: return "WaitSynchronization";
        case kSvcArbitrateLock: return "ArbitrateLock";
        case kSvcArbitrateUnlock: return "ArbitrateUnlock";
        case kSvcGetSystemTick: return "GetSystemTick";
        case kSvcConnectToNamedPort: return "ConnectToNamedPort";
        case kSvcSendSyncRequest: return "SendSyncRequest";
        case kSvcSendSyncRequestWithUserBuffer: return "SendSyncRequestWithUserBuffer";
        case kSvcGetThreadId: return "GetThreadId";
        case kSvcBreak: return "Break";
        case kSvcOutputDebugString: return "OutputDebugString";
        case kSvcGetInfo: return "GetInfo";
        case kSvcMapProcessCodeMemory: return "MapProcessCodeMemory";
        case kSvcUnmapProcessCodeMemory: return "UnmapProcessCodeMemory";
        default: return "Unknown";
    }
}

}  // namespace

SvcDispatcher::SvcDispatcher(MemorySpace& mem, Console& console)
    : mem_(mem), console_(console) {}

bool SvcDispatcher::dispatch(uint32_t svc_id, CpuState& state) {
    if (trace_) {
        console_.info("SVC " + hex64(svc_id) + " (" + svc_name(svc_id) + ")");
    }

    switch (svc_id) {
        case kSvcSetHeapSize: {
            uint64_t addr = 0;
            const uint32_t rc = mem_.set_heap_size(state.x[1], addr);
            if (trace_) {
                console_.info("SetHeapSize(" + hex64(state.x[1]) + ") -> " + hex64(addr) +
                              " rc=" + hex64(rc));
            }
            state.x[0] = rc;
            state.x[1] = addr;
            return true;
        }
        case kSvcSetMemoryPermission: {
            state.x[0] = mem_.set_memory_permission(state.x[0], state.x[1],
                                                    static_cast<uint32_t>(state.x[2]));
            return true;
        }
        case kSvcSetMemoryAttribute: {
            state.x[0] = mem_.set_memory_attribute(state.x[0], state.x[1],
                                                   static_cast<uint32_t>(state.x[2]),
                                                   static_cast<uint32_t>(state.x[3]));
            return true;
        }
        case kSvcMapMemory: {
            state.x[0] = mem_.map_memory(state.x[0], state.x[1], state.x[2]);
            return true;
        }
        case kSvcUnmapMemory: {
            state.x[0] = mem_.unmap_memory(state.x[0], state.x[1], state.x[2]);
            return true;
        }
        case kSvcQueryMemory: {
            const uint64_t out_ptr = state.x[0];
            const uint64_t query_addr = state.x[2];
            const MemoryInfo info = mem_.query_memory(query_addr);
            if (trace_) {
                console_.info("QueryMemory(" + hex64(query_addr) + ") -> base=" + hex64(info.addr) +
                              " size=" + hex64(info.size) + " type=" + hex64(info.type));
            }
            mem_.write(out_ptr, &info, sizeof(info));
            state.x[0] = kResultSuccess;
            state.x[1] = 0;  // page_info
            return true;
        }
        case kSvcExitProcess: {
            console_.info("guest called svcExitProcess");
            return false;
        }
        case kSvcCreateThread: {
            state.x[0] = kResultSuccess;
            state.x[1] = next_handle_++;
            return true;
        }
        case kSvcStartThread: {
            state.x[0] = kResultSuccess;
            return true;
        }
        case kSvcSleepThread: {
            const int64_t ns = static_cast<int64_t>(state.x[0]);
            if (ns > 0 && ns < 1000000000LL) {
                std::this_thread::sleep_for(std::chrono::nanoseconds(ns));
            }
            return true;
        }
        case kSvcGetThreadPriority: {
            state.x[0] = kResultSuccess;
            state.x[1] = thread_priority_;
            return true;
        }
        case kSvcSetThreadPriority: {
            thread_priority_ = static_cast<uint32_t>(state.x[1]);
            state.x[0] = kResultSuccess;
            return true;
        }
        case kSvcCloseHandle: {
            domain_handles_.erase(static_cast<uint32_t>(state.x[0]));
            state.x[0] = kResultSuccess;
            return true;
        }
        case kSvcWaitSynchronization: {
            state.x[0] = kResultSuccess;
            state.x[1] = 0;
            return true;
        }
        case kSvcArbitrateLock:
        case kSvcArbitrateUnlock: {
            state.x[0] = kResultSuccess;
            return true;
        }
        case kSvcGetSystemTick: {
            ticks_ += 1000;
            state.x[0] = ticks_;
            return true;
        }
        case kSvcConnectToNamedPort: {
            std::string port_name;
            mem_.read_cstr(state.x[1], 32, port_name);
            const uint32_t handle = next_handle_++;
            if (trace_) {
                console_.info("ConnectToNamedPort(\"" + port_name + "\") -> handle " + hex64(handle));
            }
            state.x[0] = kResultSuccess;
            state.x[1] = handle;
            return true;
        }
        case kSvcSendSyncRequest: {
            state.x[0] = handle_ipc(state, state.tpidrro_el0) ? kResultSuccess : kResultNotImplemented;
            return true;
        }
        case kSvcSendSyncRequestWithUserBuffer: {
            state.x[0] = handle_ipc(state, state.x[0]) ? kResultSuccess : kResultNotImplemented;
            return true;
        }
        case kSvcGetThreadId: {
            state.x[0] = kResultSuccess;
            state.x[1] = 1;
            return true;
        }
        case kSvcBreak: {
            std::string extra;
            if (state.x[2] == 4) {
                uint32_t rc = 0;
                if (mem_.read(state.x[1], &rc, sizeof(rc))) {
                    extra = " result=" + hex64(rc);
                }
            }
            console_.error("guest called svcBreak reason=" + hex64(state.x[0]) +
                           " info1=" + hex64(state.x[1]) + " info2=" + hex64(state.x[2]) + extra);
            return false;
        }
        case kSvcOutputDebugString: {
            const uint64_t str_ptr = state.x[0];
            const uint64_t len = state.x[1];
            std::string text;
            if (len > 0 && len < 65536) {
                text.resize(static_cast<size_t>(len));
                if (mem_.read(str_ptr, text.data(), static_cast<size_t>(len))) {
                    console_.debug_string(text);
                }
            }
            state.x[0] = kResultSuccess;
            return true;
        }
        case kSvcGetInfo: {
            const uint32_t info_type = static_cast<uint32_t>(state.x[1]);
            uint64_t value = 0;
            switch (info_type) {
                case 2: value = MemorySpace::kAliasBase; break;        // AliasRegionAddress
                case 3: value = MemorySpace::kAliasSize; break;        // AliasRegionSize
                case 4: value = MemorySpace::kHeapBase; break;         // HeapRegionAddress
                case 5: value = MemorySpace::kHeapMaxSize; break;      // HeapRegionSize
                case 6: value = MemorySpace::kHeapMaxSize; break;      // TotalMemorySize
                case 7: value = mem_.heap_size(); break;               // UsedMemorySize
                case 12: value = MemorySpace::kCodeBase; break;        // AslrRegionAddress
                case 13: value = 0x7FF8000000ULL; break;               // AslrRegionSize
                case 14: value = MemorySpace::kStackBase; break;       // StackRegionAddress
                case 15: value = 0x0010000000ULL; break;               // StackRegionSize
                default: break;
            }
            state.x[0] = kResultSuccess;
            state.x[1] = value;
            return true;
        }
        case kSvcMapProcessCodeMemory: {
            // x0 = handle, x1 = dst, x2 = src, x3 = size
            state.x[0] = mem_.map_memory(state.x[1], state.x[2], state.x[3]);
            return true;
        }
        case kSvcUnmapProcessCodeMemory: {
            state.x[0] = mem_.unmap_memory(state.x[1], state.x[2], state.x[3]);
            return true;
        }
        default: {
            console_.warn("unimplemented SVC " + hex64(svc_id) + " (" + svc_name(svc_id) + ")");
            state.x[0] = kResultNotImplemented;
            return true;
        }
    }
}

bool SvcDispatcher::handle_ipc(CpuState& state, uint64_t buf_addr) {
    // Non-recursive HIPC stub response: avoids Eden v0.2.1's Service.NVDRV recursion.
    uint32_t hdr[2] = {0, 0};
    if (!mem_.read(buf_addr, hdr, sizeof(hdr))) {
        return true;
    }
    const uint32_t req_type = hdr[0] & 0xFFFFu;
    uint32_t cmd_id = 0;
    uint32_t magic = 0;
    uint32_t req_words[12] = {};
    if (mem_.read(buf_addr + 0x10, req_words, sizeof(req_words))) {
        magic = req_words[0];
        cmd_id = req_words[2];
    }
    if (trace_) {
        console_.info("IPC SendSyncRequest handle=" + hex64(state.x[0]) +
                      " type=" + hex64(req_type) +
                      " magic=" + hex64(magic) +
                      " cmd=" + hex64(cmd_id));
    }

    // sm: (handle 0x100) cmd 1 = GetService -> return a moved service handle.
    const bool is_sm_get_service = (req_type == 4 && state.x[0] == 0x100 && cmd_id == 1);
    if (is_sm_get_service) {
        const uint32_t svc_handle = next_handle_++;
        std::string svc_name;
        svc_name.resize(8);
        mem_.read(buf_addr + 0x20, svc_name.data(), 8);
        while (!svc_name.empty() && svc_name.back() == '\0') svc_name.pop_back();
        if (trace_) {
            console_.info("sm:GetService(\"" + svc_name + "\") -> handle " + hex64(svc_handle));
        }
        const uint32_t resp[10] = {
            0x00000000u,          // tag
            0x80000008u,          // data_words=8, has_special_header=1
            0x00000020u,          // num_move_handles=1 (bits 8:5)
            svc_handle,           // moved handle (total so far: 16 bytes -> already 16B aligned)
            0x4F434653u,          // "SFCO" at offset 0x10
            0x00000000u,          // version
            0x00000000u,          // Result = OK
            0x00000000u,
            0x00000000u,
            0x00000000u,
        };
        mem_.write(buf_addr, resp, sizeof(resp));
        return true;
    }

    const uint32_t handle = static_cast<uint32_t>(state.x[0]);
    const bool is_domain = domain_handles_.count(handle) > 0;

    // Control messages (type 5):
    //   cmd 0 = ConvertCurrentObjectToDomain -> mark handle as domain and return object_id = 1
    //   cmd 3 = QueryPointerBufferSize       -> return size = 0x4000
    if (req_type == 5 && cmd_id == 0) {
        domain_handles_.insert(handle);
    }

    // Domain Request (type 4 on a domain session): return CmifDomainOutHeader + SFCO + out_object_id.
    if (req_type == 4 && is_domain) {
        const uint32_t out_obj_id = next_object_id_++;
        // Log the real domain object_id and command id (after CmifDomainInHeader at +0x10).
        uint32_t dom_hdr[8] = {};
        mem_.read(buf_addr + 0x10, dom_hdr, sizeof(dom_hdr));
        const uint32_t dom_obj_id = dom_hdr[1];
        const uint32_t dom_cmd = dom_hdr[6];
        if (trace_) {
            console_.info("domain IPC handle=" + hex64(handle) +
                          " obj=" + hex64(dom_obj_id) +
                          " cmd=" + hex64(dom_cmd) +
                          " -> out_obj=" + hex64(out_obj_id));
        }

        uint32_t out_rc = 0;
        uint32_t out_data0 = out_obj_id;
        uint32_t out_data1 = 1u;  // FocusState = InFocus (1) when queried
        bool has_out_object = true;
        if (dom_obj_id == 0x5) {
            // ICommonStateGetter
            switch (dom_cmd) {
                case 0x0:  // GetEventHandle
                    out_data0 = out_obj_id;  // event handle
                    out_data1 = 0;
                    break;
                case 0x1:  // ReceiveMessage
                    out_rc = 0x680u;  // AM NoMessages
                    out_data0 = 0;
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                case 0x5:  // GetOperationMode
                    out_data0 = 0;  // Handheld
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                case 0x6:  // GetPerformanceMode
                    out_data0 = 0;  // Handheld
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                case 0x9:  // GetCurrentFocusState
                    out_data0 = 1u;  // InFocus
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                case 0xd:  // GetAcquiredSleepLockEvent
                    out_data0 = out_obj_id;
                    out_data1 = 0;
                    break;
                default:
                    break;
            }
        } else if (dom_obj_id == 0x3) {
            // IApplicationFunctions
            switch (dom_cmd) {
                case 0x28:  // NotifyRunning -> bool
                    out_data0 = 0;
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                default:
                    break;
            }
        } else if (dom_obj_id == 0x2) {
            // IApplicationProxy
            switch (dom_cmd) {
                case 0x0:  // GetCommonStateGetter
                case 0x1:  // GetSelfController
                case 0x2:  // GetWindowController
                case 0x3:  // GetAudioController
                case 0x4:  // GetDisplayController
                case 0x5:  // GetProcessWindingController
                case 0xb:  // GetLibraryAppletSelfAccessor
                case 0x14: // GetApplicationFunctions
                case 0x64: // GetDebugFunctions
                    out_data0 = out_obj_id;
                    out_data1 = 1u;
                    break;
                default:
                    break;
            }
        } else if (dom_obj_id == 0x7) {
            // IWindowController
            switch (dom_cmd) {
                case 0x1:  // GetAppletResourceUserId
                    out_data0 = 0;
                    out_data1 = 0;
                    has_out_object = false;
                    break;
                case 0x0:  // AcquireRightsToUseIdentityInfo
                default:
                    break;
            }
        }

        const uint32_t resp[16] = {
            0x00000000u,          // tag
            0x0000000Cu,          // data_words=12, no special header
            0x00000000u, 0x00000000u,  // padding to 16-byte alignment
            // CmifDomainOutHeader (16 bytes)
            has_out_object ? 0x00000001u : 0x00000000u,  // num_out_objects
            0x00000000u,          // padding
            0x00000000u,
            0x00000000u,
            // CmifOutHeader ("SFCO")
            0x4F434653u,          // "SFCO"
            0x00000000u,          // version
            out_rc,               // Result
            0x00000000u,
            // Out object id array / output data
            out_data0,
            out_data1,
            0x00000000u,
            0x00000000u,
        };
        mem_.write(buf_addr, resp, sizeof(resp));
        return true;
    }

    const uint32_t out_word0 = (req_type == 5 && cmd_id == 0) ? 1u
                             : (req_type == 5 && cmd_id == 3) ? 0x4000u
                             : 0u;

    // Default CMIF response with Result = 0 and no handles.
    const uint32_t resp[12] = {
        0x00000000u,          // tag
        0x00000008u,          // data_words=8, no special header
        0x00000000u, 0x00000000u,  // padding to 16-byte alignment
        0x4F434653u,          // "SFCO"
        0x00000000u,          // version
        0x00000000u,          // Result = OK
        0x00000000u,
        out_word0,            // object_id (cmd 0) or pointer buffer size (cmd 3)
        0x00000000u,
        0x00000000u,
        0x00000000u,
    };
    mem_.write(buf_addr, resp, sizeof(resp));
    return true;
}

}  // namespace cauldron
