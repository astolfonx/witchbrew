#include "svc.hpp"

#include "console.hpp"
#include "cpu.hpp"
#include "memory.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace cauldron {

namespace {

constexpr uint32_t kResultSuccess = 0x0;
constexpr uint32_t kResultNotImplemented = 0x1E01;
constexpr uint32_t kResultInvalidAddress = 0xCC01;
constexpr uint32_t kResultInvalidSize = 0xCA01;
constexpr uint32_t kResultInvalidCurrentMemory = 0xD401;
constexpr uint32_t kResultOutOfMemory = 0xCE01;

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
constexpr uint32_t kSvcSignalEvent = 0x11;
constexpr uint32_t kSvcClearEvent = 0x12;
constexpr uint32_t kSvcMapSharedMemory = 0x13;
constexpr uint32_t kSvcUnmapSharedMemory = 0x14;
constexpr uint32_t kSvcGetThreadPriority = 0x0C;
constexpr uint32_t kSvcSetThreadPriority = 0x0D;
constexpr uint32_t kSvcCloseHandle = 0x16;
constexpr uint32_t kSvcResetSignal = 0x17;
constexpr uint32_t kSvcWaitSynchronization = 0x18;
constexpr uint32_t kSvcCancelSynchronization = 0x19;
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
        case kSvcSignalEvent: return "SignalEvent";
        case kSvcClearEvent: return "ClearEvent";
        case kSvcMapSharedMemory: return "MapSharedMemory";
        case kSvcUnmapSharedMemory: return "UnmapSharedMemory";
        case kSvcGetThreadPriority: return "GetThreadPriority";
        case kSvcSetThreadPriority: return "SetThreadPriority";
        case kSvcCloseHandle: return "CloseHandle";
        case kSvcWaitSynchronization: return "WaitSynchronization";
        case kSvcCancelSynchronization: return "CancelSynchronization";
        case kSvcResetSignal: return "ResetSignal";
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

struct IpcResponse {
    uint32_t result = 0;
    bool domain = false;
    std::vector<uint32_t> data;
    std::vector<uint32_t> objects;
    std::vector<uint32_t> copy_handles;
    std::vector<uint32_t> move_handles;
};

void store_u32(std::vector<uint8_t>& buffer, size_t offset, uint32_t value) {
    buffer[offset + 0] = static_cast<uint8_t>(value);
    buffer[offset + 1] = static_cast<uint8_t>(value >> 8);
    buffer[offset + 2] = static_cast<uint8_t>(value >> 16);
    buffer[offset + 3] = static_cast<uint8_t>(value >> 24);
}

// Build a HIPC response with the same aligned CMIF layout used by libnx.
// Output objects on a domain are IDs; on a regular session they are move
// handles. Event/shared-memory handles are copied handles in the special
// header, before the aligned CMIF data area.
bool write_ipc_response(MemorySpace& mem, uint64_t addr, const IpcResponse& response) {
    const size_t num_handles = response.copy_handles.size() + response.move_handles.size();
    const bool has_special_header = num_handles != 0;

    size_t cursor = 8;  // HipcHeader
    if (has_special_header) cursor += 4;  // HipcSpecialHeader
    cursor += num_handles * sizeof(uint32_t);
    const size_t cmif_offset = (cursor + 15) & ~size_t(15);

    const size_t payload_bytes = response.domain
        ? (response.data.size() + response.objects.size()) * sizeof(uint32_t)
        : response.data.size() * sizeof(uint32_t);
    size_t total = cmif_offset + (response.domain ? 32 : 16) + payload_bytes;
    const size_t min_total = response.domain ? 64 : (has_special_header ? 40 : 48);
    total = (std::max(total, min_total) + 3) & ~size_t(3);

    std::vector<uint8_t> buffer(total, 0);
    store_u32(buffer, 0, 0);  // no response statics/buffers
    const uint32_t data_words = response.domain ? 12u : 8u;
    store_u32(buffer, 4, data_words | (has_special_header ? 0x80000000u : 0u));

    if (has_special_header) {
        const uint32_t special =
            (static_cast<uint32_t>(response.copy_handles.size()) << 1) |
            (static_cast<uint32_t>(response.move_handles.size()) << 5);
        store_u32(buffer, 8, special);
        size_t handle_offset = 12;
        for (const uint32_t handle : response.copy_handles) {
            store_u32(buffer, handle_offset, handle);
            handle_offset += 4;
        }
        for (const uint32_t handle : response.move_handles) {
            store_u32(buffer, handle_offset, handle);
            handle_offset += 4;
        }
    }

    if (response.domain) {
        store_u32(buffer, cmif_offset, static_cast<uint32_t>(response.objects.size()));
        store_u32(buffer, cmif_offset + 16, 0x4F434653u);  // SFCO
        store_u32(buffer, cmif_offset + 20, 0);
        store_u32(buffer, cmif_offset + 24, response.result);
        store_u32(buffer, cmif_offset + 28, 0);
        const size_t data_offset = cmif_offset + 32;
        for (size_t i = 0; i < response.data.size(); ++i) {
            store_u32(buffer, data_offset + i * 4, response.data[i]);
        }
        const size_t objects_offset = data_offset + response.data.size() * 4;
        for (size_t i = 0; i < response.objects.size(); ++i) {
            store_u32(buffer, objects_offset + i * 4, response.objects[i]);
        }
    } else {
        store_u32(buffer, cmif_offset, 0x4F434653u);  // SFCO
        store_u32(buffer, cmif_offset + 4, 0);
        store_u32(buffer, cmif_offset + 8, response.result);
        store_u32(buffer, cmif_offset + 12, 0);
        for (size_t i = 0; i < response.data.size(); ++i) {
            store_u32(buffer, cmif_offset + 16 + i * 4, response.data[i]);
        }
    }

    return mem.write(addr, buffer.data(), buffer.size());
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
        case kSvcMapSharedMemory: {
            const uint32_t shared_handle = static_cast<uint32_t>(state.x[0]);
            const uint64_t addr = state.x[1];
            const uint64_t size = state.x[2];
            std::string error;
            if ((addr & (kPageSize - 1)) != 0) {
                state.x[0] = kResultInvalidAddress;
            } else if (size == 0 || (size & (kPageSize - 1)) != 0) {
                state.x[0] = kResultInvalidSize;
            } else if (!mem_.map_region(addr, size, MemoryState::Shared,
                                        static_cast<uint32_t>(state.x[3]) & PermRWX, error)) {
                state.x[0] = error.find("overlap") != std::string::npos
                    ? kResultInvalidCurrentMemory : kResultOutOfMemory;
                if (trace_) console_.warn("MapSharedMemory failed: " + error);
            } else {
                state.x[0] = kResultSuccess;
                if (trace_) {
                    console_.info("MapSharedMemory(handle=" + hex64(shared_handle) +
                                  " addr=" + hex64(addr) + " size=" + hex64(size) + ")");
                }
            }
            return true;
        }
        case kSvcUnmapSharedMemory: {
            std::string error;
            state.x[0] = mem_.unmap_region(state.x[1], state.x[2], error)
                ? kResultSuccess : kResultInvalidCurrentMemory;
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
        case kSvcSignalEvent:
        case kSvcClearEvent:
        case kSvcResetSignal:
            state.x[0] = kResultSuccess;
            return true;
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
        case kSvcCancelSynchronization:
            state.x[0] = kResultSuccess;
            return true;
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
    const uint32_t handle = static_cast<uint32_t>(state.x[0]);
    bool is_domain = domain_handles_.count(handle) > 0;

    uint32_t hdr[2] = {0, 0};
    if (!mem_.read(buf_addr, hdr, sizeof(hdr))) {
        return true;
    }
    const uint32_t req_type = hdr[0] & 0xFFFFu;
    const uint32_t num_send_statics = (hdr[0] >> 16) & 0xFu;
    const uint32_t num_send_buffers = (hdr[0] >> 20) & 0xFu;
    const uint32_t num_recv_buffers = (hdr[0] >> 24) & 0xFu;
    const uint32_t num_exch_buffers = (hdr[0] >> 28) & 0xFu;

    // Locate the CMIF data area using the actual HIPC request layout. In
    // particular, send_pid and input handles move it away from +0x10.
    uint64_t cursor = 8;  // HipcHeader
    uint32_t special = 0;
    if (hdr[1] & 0x80000000u) {
        if (!mem_.read(buf_addr + 8, &special, sizeof(special))) return true;
        cursor = 12;  // HipcHeader + HipcSpecialHeader
        if (special & 1u) cursor += 8;  // send_pid
        cursor += 4ull * ((((special >> 1) & 0xFu)) + (((special >> 5) & 0xFu)));
    }
    cursor += 8ull * num_send_statics;
    cursor += 12ull * (num_send_buffers + num_recv_buffers + num_exch_buffers);
    const uint64_t cmif_offset = (cursor + 15) & ~uint64_t(15);

    uint32_t magic = 0;
    uint32_t cmd_id = 0;
    uint32_t dom_obj_id = 0;
    uint32_t domain_type = 0;
    uint64_t data_offset = cmif_offset + 16;

    if (req_type == 4) {
        // A domain request starts with CmifDomainInHeader; a regular request
        // starts directly with CmifInHeader ("SFCI").
        uint32_t first[4] = {};
        if (mem_.read(buf_addr + cmif_offset, first, sizeof(first))) {
            const uint32_t first_type = first[0] & 0xFFu;
            if (first_type == 1 || first_type == 2) {
                is_domain = true;
                domain_handles_.insert(handle);
                domain_type = first_type;
                dom_obj_id = first[1];
                if (domain_type == 1) {
                    uint32_t cmif_hdr[4] = {};
                    if (mem_.read(buf_addr + cmif_offset + 16, cmif_hdr, sizeof(cmif_hdr))) {
                        magic = cmif_hdr[0];
                        cmd_id = cmif_hdr[2];
                        data_offset = cmif_offset + 32;
                    }
                }
            } else {
                magic = first[0];
                cmd_id = first[2];
            }
        }
    } else if (req_type == 5 || req_type == 6 || req_type == 7) {
        uint32_t cmif_hdr[4] = {};
        if (mem_.read(buf_addr + cmif_offset, cmif_hdr, sizeof(cmif_hdr))) {
            magic = cmif_hdr[0];
            cmd_id = cmif_hdr[2];
        }
    }

    if (trace_) {
        console_.info("IPC SendSyncRequest handle=" + hex64(handle) +
                      " type=" + hex64(req_type) +
                      " magic=" + hex64(magic) +
                      " cmd=" + hex64(cmd_id) +
                      " cmif_off=" + hex64(cmif_offset));
    }

    IpcResponse response;
    response.domain = is_domain && req_type == 4;

    // sm: cmd 1 = GetService -> return a moved service handle.
    const bool is_sm_get_service = (req_type == 4 && handle == 0x100 && cmd_id == 1);
    if (is_sm_get_service) {
        const uint32_t svc_handle = next_handle_++;
        std::string svc_name;
        svc_name.resize(8);
        mem_.read(buf_addr + data_offset, svc_name.data(), 8);
        while (!svc_name.empty() && svc_name.back() == '\0') svc_name.pop_back();
        service_names_[svc_handle] = svc_name;
        if (trace_) {
            console_.info("sm:GetService(\"" + svc_name + "\") -> handle " + hex64(svc_handle));
        }
        response.move_handles.push_back(svc_handle);
        write_ipc_response(mem_, buf_addr, response);
        return true;
    }

    // hid is a regular (non-domain) service in libnx. CreateAppletResource
    // returns a moved session handle; GetSharedMemoryHandle returns a copied
    // shared-memory handle. Without these lists libnx receives handle zero.
    const auto service_it = service_names_.find(handle);
    const bool is_hid_root = service_it != service_names_.end() && service_it->second == "hid";
    const auto role_it = session_roles_.find(handle);
    const bool is_hid_resource = role_it != session_roles_.end() && role_it->second == "hid_applet_resource";
    if (req_type == 4 && !is_domain && cmd_id == 0 && is_hid_root) {
        const uint32_t child = next_handle_++;
        session_roles_[child] = "hid_applet_resource";
        if (trace_) console_.info("hid:CreateAppletResource -> handle " + hex64(child));
        response.move_handles.push_back(child);
        write_ipc_response(mem_, buf_addr, response);
        return true;
    }
    if (req_type == 4 && !is_domain && cmd_id == 0 && is_hid_resource) {
        const uint32_t shared_handle = next_handle_++;
        shared_memory_handles_.insert(shared_handle);
        session_roles_[shared_handle] = "shared-memory";
        if (trace_) console_.info("hid:GetSharedMemoryHandle -> handle " + hex64(shared_handle));
        response.copy_handles.push_back(shared_handle);
        write_ipc_response(mem_, buf_addr, response);
        return true;
    }

    // Control messages (type 5):
    //   cmd 0 = ConvertCurrentObjectToDomain -> object_id = 1
    //   cmd 2/4 = CloneCurrentObject[Ex]     -> moved handle
    //   cmd 3 = QueryPointerBufferSize       -> size = 0x4000
    if (req_type == 5 && cmd_id == 0) {
        domain_handles_.insert(handle);
        response.data = {1};
    } else if (req_type == 5 && cmd_id == 3) {
        response.data = {0x4000};
    } else if (req_type == 5 && (cmd_id == 2 || cmd_id == 4)) {
        response.move_handles.push_back(next_handle_++);
    }

    if (response.domain) {
        // Domain close requests contain only CmifDomainInHeader.
        if (domain_type == 2) {
            write_ipc_response(mem_, buf_addr, response);
            return true;
        }

        const uint32_t out_obj_id = next_object_id_++;
        response.objects.push_back(out_obj_id);  // default: session getter
        if (trace_) {
            console_.info("domain IPC handle=" + hex64(handle) +
                          " obj=" + hex64(dom_obj_id) +
                          " cmd=" + hex64(cmd_id) +
                          " -> out_obj=" + hex64(out_obj_id));
        }

        if (dom_obj_id == 0x5) {
            // ICommonStateGetter
            switch (cmd_id) {
                case 0x0:  // GetEventHandle
                case 0xd:  // GetAcquiredSleepLockEvent
                    response.objects.clear();
                    response.copy_handles.push_back(next_handle_++);
                    break;
                case 0x1:  // ReceiveMessage
                    response.result = 0x680u;  // AM NoMessages
                    response.objects.clear();
                    response.data.clear();
                    break;
                case 0x5:  // GetOperationMode
                    response.objects.clear();
                    response.data = {0};  // Handheld
                    break;
                case 0x6:  // GetPerformanceMode
                    response.objects.clear();
                    response.data = {0};
                    break;
                case 0x9:  // GetCurrentFocusState
                    response.objects.clear();
                    response.data = {1};  // InFocus
                    break;
                default:
                    break;
            }
        } else if (dom_obj_id == 0x3) {
            // IApplicationFunctions
            if (cmd_id == 0x28) {  // NotifyRunning -> bool
                response.objects.clear();
                response.data = {0};
            }
        } else if (dom_obj_id == 0x6) {
            // ISelfController
            if (cmd_id == 0x5b) {  // GetAccumulatedSuspendedTickChangedEvent
                response.objects.clear();
                response.copy_handles.push_back(next_handle_++);
            }
        } else if (dom_obj_id == 0x7) {
            // IWindowController
            if (cmd_id == 0x1) {  // GetAppletResourceUserId (u64)
                response.objects.clear();
                response.data = {0, 0};
            }
        }

        write_ipc_response(mem_, buf_addr, response);
        return true;
    }

    // Default CMIF response with Result = 0 and no handles.
    write_ipc_response(mem_, buf_addr, response);
    return true;
}

}  // namespace cauldron
