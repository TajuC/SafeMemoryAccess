#pragma once
#include <Windows.h>
#include <winternl.h>
#include <optional>
#include <type_traits>
#include <vector>
#include <unordered_map>
#include <string>
 
 
using pNtReadVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, ULONG, PULONG);
using pNtWriteVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, ULONG, PULONG);
class SafeMemoryAccess {
public:
 
    enum class Gpr32 : uint8_t {
        EAX = 0xB8,
        ECX = 0xB9,
        EDX = 0xBA,
        EBX = 0xBB,
        ESP = 0xBC,
        EBP = 0xBD,
        ESI = 0xBE,
        EDI = 0xBF,
    };
 
    inline static HANDLE hProc = GetCurrentProcess();
    inline static const pNtReadVirtualMemory NtRead = reinterpret_cast<pNtReadVirtualMemory>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtReadVirtualMemory"));
    inline static const pNtWriteVirtualMemory NtWrite = reinterpret_cast<pNtWriteVirtualMemory>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteVirtualMemory"));
 
    template<typename T>
    static __forceinline bool ReadRaw(HANDLE proc, uintptr_t address, T& out) {
        ULONG bytes = 0;
        return NT_SUCCESS(NtRead(proc, reinterpret_cast<PVOID>(address), &out, sizeof(T), &bytes)) &&
            bytes == sizeof(T);
    }
 
    template<typename T>
    static __forceinline bool WriteRaw(HANDLE proc, uintptr_t address, const T& value) {
        ULONG bytes = 0;
        return NT_SUCCESS(NtWrite(proc, reinterpret_cast<PVOID>(address), const_cast<T*>(&value), sizeof(T), &bytes)) &&
            bytes == sizeof(T);
    }
 
    static __forceinline bool IsReadable(void* ptr) {
        MEMORY_BASIC_INFORMATION mbi{};
        return ptr && VirtualQuery(ptr, &mbi, sizeof(mbi)) &&
            mbi.State == MEM_COMMIT &&
            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE));
    }
 
    static __forceinline bool isRWX(void* ptr)
    {
        /* range for RWX*/ 
        const uintptr_t base = 0x14B506058;
        const size_t size = 0x30000;
        const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        if (addr < base || addr >= base + size)
        {
            return false;
        }
 
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(ptr, &mbi, sizeof(mbi)))
            return false;
        if (mbi.State != MEM_COMMIT)
            return false;
        const DWORD protect = mbi.Protect;
        if (protect & (PAGE_GUARD | PAGE_NOACCESS))
            return false;
        return protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ;
    }
 
    inline static const std::unordered_map<std::string, size_t> defaultLabels_MSCRC{
        { "context", 2 },
        { "je1",     0x10 },
        { "je2",     0x1C },
        { "xor",     0x22 }
    };
 
    inline static std::unordered_map<uintptr_t, uintptr_t> installedHooks;
 
    static __forceinline void SetProcessHandle(HANDLE handle) {
        hProc = handle;
    }
 
    template<typename T>
    static __forceinline std::optional<T> Read(uintptr_t address) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return std::nullopt;
        T value{};
        return ReadRaw(hProc, address, value) ? std::optional<T>{value} : std::nullopt;
    }
 
    template<typename T>
    static __forceinline bool Write(uintptr_t address, const T& value) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return false;
        return WriteRaw(hProc, address, value);
    }
 
    template<typename T, typename OffsetType = uint32_t>
    static __forceinline std::optional<T> ReadChain(uintptr_t base, const std::vector<OffsetType>& offsets) {
        uintptr_t addr = base;
        for (size_t i = 0; i < offsets.size(); ++i) {
            if (i > 0) {
                auto next = Read<uintptr_t>(addr);
                if (!next) return std::nullopt;
                addr = *next;
            }
            addr += static_cast<uintptr_t>(offsets[i]);
        }
        return Read<T>(addr);
    }
 
    static __forceinline bool ReadBytes(uintptr_t address, void* out, size_t size) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return false;
        ULONG bytes = 0;
        return NT_SUCCESS(NtRead(hProc, reinterpret_cast<PVOID>(address), out, static_cast<ULONG>(size), &bytes)) &&
            bytes == size;
    }
 
 
    static __forceinline void Free(uintptr_t p)
    {
        if (p) VirtualFree(reinterpret_cast<void*>(p), 0, MEM_RELEASE);
    }
 
    template<typename T, typename... Offsets>
    static __forceinline std::optional<T> ReadField(uintptr_t base, Offsets... offs) {
        constexpr size_t Count = sizeof...(offs);
        static_assert(Count >= 1, "At least one offset is required.");
        uintptr_t addr = base;
        uint32_t offsets[Count] = { static_cast<uint32_t>(offs)... };
 
        for (size_t i = 0; i < Count; ++i) {
            auto ptr = Read<uintptr_t>(addr);
            if (!ptr) return std::nullopt;
            addr = *ptr + offsets[i];
        }
        return Read<T>(addr);
    }
 
    static __forceinline bool MovRegImm32(uintptr_t address, Gpr32 reg, uint32_t value) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return false;
 
        BYTE patch[5] = { static_cast<BYTE>(reg) };
        memcpy(&patch[1], &value, sizeof(value));
        return WriteBytes(address, patch, sizeof(patch));
    }
 
    template<typename T>
    static __forceinline std::optional<std::vector<T>> ReadArray(uintptr_t address, size_t count) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return std::nullopt;
 
        std::vector<T> result(count);
        ULONG bytes = 0;
        if (!NT_SUCCESS(NtRead(hProc, reinterpret_cast<void*>(address), result.data(), static_cast<ULONG>(count * sizeof(T)), &bytes)))
            return std::nullopt;
 
        if (bytes != count * sizeof(T))
            return std::nullopt;
 
        return result;
    }
 
 
 
    static __forceinline bool WriteBytes(uintptr_t address, const void* data, size_t size) {
        DWORD oldProtect = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(address), size, PAGE_EXECUTE_READWRITE, &oldProtect))
            return false;
 
        ULONG bytes = 0;
        bool success = NT_SUCCESS(NtWrite(hProc, reinterpret_cast<void*>(address), const_cast<void*>(data), static_cast<ULONG>(size), &bytes)) && bytes == size;
 
        VirtualProtect(reinterpret_cast<void*>(address), size, oldProtect, &oldProtect);
        return success;
    }
 
    static __forceinline bool WriteJmp64(uintptr_t addr, uintptr_t dst)
    {
        const uint8_t tmpl[13] = { 0x49,0xBA,0,0,0,0,0,0,0,0, 0x41,0xFF,0xE2 };
        uint8_t patch[13];
        memcpy(patch, tmpl, 13);
        memcpy(patch + 2, &dst, sizeof(dst));
        return WriteBytes(addr, patch, 13);
    }
 
    static __forceinline bool IsJmpTo(uintptr_t address, uintptr_t target) {
        uint8_t buffer[14] = {};
        if (!ReadBytes(address, buffer, sizeof(buffer)))
            return false;
        return buffer[0] == 0x49 && buffer[1] == 0xB8 &&
            *reinterpret_cast<uintptr_t*>(&buffer[2]) == target &&
            buffer[10] == 0x41 && buffer[11] == 0xFF && buffer[12] == 0xE2;
    }
 
    static __forceinline bool WriteNop(uintptr_t address, size_t count) {
        if (!IsReadable(reinterpret_cast<void*>(address)))
            return false;
 
        std::vector<uint8_t> nops(count, 0x90);
        return WriteBytes(address, nops.data(), nops.size());
    }
 
    static __forceinline std::optional<uintptr_t> malloc(size_t sz, DWORD prot = PAGE_EXECUTE_READWRITE) {
        if (void* m = VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, prot))
            return reinterpret_cast<uintptr_t>(m);
        return std::nullopt;
    }
 
    static __forceinline bool FixRel8(uint8_t* buffer, size_t from, size_t to) {
        if (!buffer) return false;
        int8_t rel = static_cast<int8_t>(to - (from + 2));
        buffer[from + 1] = static_cast<uint8_t>(rel);
        return true;
    }
 
    static __forceinline bool FixRel8(uint8_t* buffer, const std::unordered_map<std::string, size_t>& labels, const std::string& fromLabel, const std::string& toLabel) {
        auto fromIt = labels.find(fromLabel);
        auto toIt = labels.find(toLabel);
        if (fromIt == labels.end() || toIt == labels.end())
            return false;
        return FixRel8(buffer, fromIt->second, toIt->second);
    }
 
    template<typename T>
    static __forceinline bool Insert(uint8_t* buffer, size_t offset, T value) {
        if (!buffer) return false;
        *reinterpret_cast<T*>(buffer + offset) = value;
        return true;
    }
 
    static __forceinline bool PatchRel32(uint8_t* code, size_t offset, uintptr_t target, uintptr_t src) {
        int32_t rel = static_cast<int32_t>(target - (src + 4));
        return Insert<int32_t>(code, offset, rel);
    }
 
    static __forceinline bool IsValid(void* ptr) {
        return IsReadable(ptr);
    }
 
    static __forceinline bool InstallShellHook(
        uintptr_t targetAddress,
        const uint8_t* shellcodeTemplate,
        size_t shellcodeSize,
        uintptr_t /*returnTo*/,
        uintptr_t contextPtr,
        const std::unordered_map<std::string, size_t>& labels
    ) {
        if (!IsValid(reinterpret_cast<void*>(targetAddress)) || !shellcodeTemplate || shellcodeSize < 30 || !contextPtr)
            return false;
 
        if (auto it = installedHooks.find(targetAddress); it != installedHooks.end()) {
            uint8_t check[14]{};
            if (ReadBytes(targetAddress, check, sizeof(check)) &&
                check[0] == 0x49 && check[1] == 0xB8 &&
                *reinterpret_cast<uintptr_t*>(&check[2]) == it->second &&
                check[10] == 0x41 && check[11] == 0xFF && check[12] == 0xE2)
                return true;
            installedHooks.erase(it);
        }
 
        auto stub = malloc(shellcodeSize);
        if (!stub) return false;
 
        std::vector<uint8_t> code(shellcodeTemplate, shellcodeTemplate + shellcodeSize);
        Insert<uint64_t>(code.data(), labels.at("context"), contextPtr);
        FixRel8(code.data(), labels, "je1", "xor");
        FixRel8(code.data(), labels, "je2", "xor");
 
        return WriteBytes(*stub, code.data(), shellcodeSize) &&
            WriteJmp64(targetAddress, *stub) &&
            (installedHooks[targetAddress] = *stub, true);
    }
 
 
    static __forceinline std::optional<uintptr_t> malloc_near(uintptr_t target, size_t size, size_t maxDistance = 0x7FFFFFFF) {
    constexpr size_t granularity = 0x10000;
    const uintptr_t base = target & ~(granularity - 1);
 
    for (size_t i = 1; i < maxDistance / granularity; ++i) {
        uintptr_t before = base > i * granularity ? base - i * granularity : 0;
        uintptr_t after = base + i * granularity;
 
        if (void* p = VirtualAlloc(reinterpret_cast<void*>(before), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE))
            return reinterpret_cast<uintptr_t>(p);
        if (void* p = VirtualAlloc(reinterpret_cast<void*>(after), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE))
            return reinterpret_cast<uintptr_t>(p);
    }
 
    return std::nullopt;
}
 
};
