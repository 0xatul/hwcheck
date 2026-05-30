// PC Hardware Check
// Build with MSVC:
//   cl /nologo /EHsc /std:c++17 /W4 /DUNICODE /D_UNICODE src/hwcheck/main.cpp /link iphlpapi.lib user32.lib
// Required Windows libraries: iphlpapi.lib, user32.lib

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "user32.lib")

namespace {

constexpr const char* kToolName = "hwcheck";
constexpr const char* kToolVersion = "1.0.0";
constexpr const wchar_t* kReportFileName = L"hw-report.txt";
constexpr const char* kPrivacyNote =
    "This tool only reads CPU, memory, OS, and network-adapter capability metadata. "
    "It does not upload data or read personal files.";
constexpr std::uint64_t kEightGiB = 8ULL * 1024ULL * 1024ULL * 1024ULL;

struct CpuidRegisters {
    int eax = 0;
    int ebx = 0;
    int ecx = 0;
    int edx = 0;
};

struct CpuInfo {
    bool detected = false;
    std::string vendor;
    std::string brand;
    unsigned int maxBasicLeaf = 0;
    unsigned int maxExtendedLeaf = 0;
    bool isIntel = false;
    bool intelPt = false;
    bool vmx = false;
    bool rdtscp = false;
    bool invariantTsc = false;
    bool aesNi = false;
    bool avx = false;
    bool hypervisorPresent = false;
    bool hasLeaf1 = false;
    bool hasLeaf7 = false;
    bool hasLeaf14 = false;
    CpuidRegisters leaf1;
    CpuidRegisters leaf7;
    CpuidRegisters leaf14;
    std::vector<std::pair<unsigned int, CpuidRegisters>> ptSubleaves;
};

struct SystemInfo {
    bool memoryDetected = false;
    std::uint64_t ramBytes = 0;
    std::string windowsVersion;
    std::string osArchitecture;
    std::string processArchitecture;
};

struct AdapterInfo {
    std::string description;
    std::string interfaceType;
    std::string vendorHint;
    bool appearsEthernet = false;
    bool likelyPhysical = false;
};

struct NetworkInfo {
    bool requested = true;
    bool detected = false;
    bool wifiPresent = false;
    bool ethernetPresent = false;
    bool intelEthernetPresent = false;
    std::string kdnetHint = "NOT VERIFIED";
    std::vector<AdapterInfo> adapters;
};

struct Options {
    bool console = false;
    bool json = false;
    bool verbose = false;
    bool network = true;
    bool dialog = true;
    bool help = false;
};

struct CheckResult {
    CpuInfo cpu;
    SystemInfo system;
    NetworkInfo network;
    std::string timestamp;
    std::string verdict;
    std::string recommendation;
    std::vector<std::string> warnings;
};

CpuidRegisters Cpuid(int leaf, int subleaf = 0) {
    int values[4] = {};
    __cpuidex(values, leaf, subleaf);
    return {values[0], values[1], values[2], values[3]};
}

bool HasBit(int value, unsigned int bit) {
    return (static_cast<unsigned int>(value) & (1U << bit)) != 0;
}

std::string Trim(const std::string& input) {
    const std::string withoutTerminator = input.substr(0, input.find('\0'));
    const auto first = withoutTerminator.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return "";
    }
    const auto last = withoutTerminator.find_last_not_of(" \t\r\n");
    return withoutTerminator.substr(first, last - first + 1);
}

std::string WideToUtf8(const wchar_t* input) {
    if (input == nullptr || *input == L'\0') {
        return "";
    }
    const int count = WideCharToMultiByte(CP_UTF8, 0, input, -1, nullptr, 0, nullptr, nullptr);
    if (count <= 1) {
        return "";
    }
    std::string output(static_cast<std::size_t>(count), '\0');
    WideCharToMultiByte(CP_UTF8, 0, input, -1, output.data(), count, nullptr, nullptr);
    output.resize(static_cast<std::size_t>(count - 1));
    return output;
}

std::wstring Utf8ToWide(const std::string& input) {
    if (input.empty()) {
        return L"";
    }
    const int count = MultiByteToWideChar(CP_UTF8, 0, input.data(), static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0) {
        return L"";
    }
    std::wstring output(static_cast<std::size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, input.data(), static_cast<int>(input.size()), output.data(), count);
    return output;
}

std::string LowerAscii(std::string input) {
    std::transform(input.begin(), input.end(), input.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return input;
}

bool ContainsAny(const std::string& text, const std::vector<std::string>& words) {
    const std::string lower = LowerAscii(text);
    for (const auto& word : words) {
        if (lower.find(word) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string Hex32(int value) {
    std::ostringstream out;
    out << "0x" << std::uppercase << std::hex << std::setw(8) << std::setfill('0')
        << static_cast<unsigned int>(value);
    return out.str();
}

std::string FormatRegisters(const CpuidRegisters& registers) {
    std::ostringstream out;
    out << "EAX=" << Hex32(registers.eax)
        << " EBX=" << Hex32(registers.ebx)
        << " ECX=" << Hex32(registers.ecx)
        << " EDX=" << Hex32(registers.edx);
    return out.str();
}

std::string FormatLeaf(unsigned int leaf) {
    std::ostringstream out;
    out << "0x" << std::uppercase << std::hex << leaf;
    return out.str();
}

CpuInfo ReadCpuInfo() {
    CpuInfo cpu;
    const CpuidRegisters leaf0 = Cpuid(0);
    cpu.maxBasicLeaf = static_cast<unsigned int>(leaf0.eax);

    char vendor[13] = {};
    std::memcpy(vendor + 0, &leaf0.ebx, sizeof(leaf0.ebx));
    std::memcpy(vendor + 4, &leaf0.edx, sizeof(leaf0.edx));
    std::memcpy(vendor + 8, &leaf0.ecx, sizeof(leaf0.ecx));
    cpu.vendor = vendor;
    cpu.detected = !cpu.vendor.empty();
    cpu.isIntel = cpu.vendor == "GenuineIntel";

    const CpuidRegisters extended0 = Cpuid(static_cast<int>(0x80000000U));
    cpu.maxExtendedLeaf = static_cast<unsigned int>(extended0.eax);

    if (cpu.maxBasicLeaf >= 1) {
        cpu.hasLeaf1 = true;
        cpu.leaf1 = Cpuid(1);
        // Leaf 1 ECX: VMX bit 5, AES-NI bit 25, AVX bit 28, hypervisor-present bit 31.
        cpu.vmx = HasBit(cpu.leaf1.ecx, 5);
        cpu.aesNi = HasBit(cpu.leaf1.ecx, 25);
        cpu.avx = HasBit(cpu.leaf1.ecx, 28);
        cpu.hypervisorPresent = HasBit(cpu.leaf1.ecx, 31);
    }

    if (cpu.maxBasicLeaf >= 7) {
        cpu.hasLeaf7 = true;
        cpu.leaf7 = Cpuid(7, 0);
        // Leaf 7 subleaf 0 EBX bit 25 reports Intel Processor Trace support.
        cpu.intelPt = HasBit(cpu.leaf7.ebx, 25);
    }

    if (cpu.maxBasicLeaf >= 0x14) {
        cpu.hasLeaf14 = true;
        cpu.leaf14 = Cpuid(0x14, 0);
        const unsigned int maximumSubleaf =
            (std::min)(static_cast<unsigned int>(cpu.leaf14.eax), 32U);
        for (unsigned int subleaf = 1; subleaf <= maximumSubleaf; ++subleaf) {
            const CpuidRegisters values = Cpuid(0x14, static_cast<int>(subleaf));
            if (values.eax == 0 && values.ebx == 0 && values.ecx == 0 && values.edx == 0) {
                break;
            }
            cpu.ptSubleaves.push_back({subleaf, values});
        }
    }

    if (cpu.maxExtendedLeaf >= 0x80000001U) {
        const CpuidRegisters values = Cpuid(static_cast<int>(0x80000001U));
        // Extended leaf 0x80000001 EDX bit 27 reports RDTSCP.
        cpu.rdtscp = HasBit(values.edx, 27);
    }
    if (cpu.maxExtendedLeaf >= 0x80000007U) {
        const CpuidRegisters values = Cpuid(static_cast<int>(0x80000007U));
        // Extended leaf 0x80000007 EDX bit 8 reports invariant TSC.
        cpu.invariantTsc = HasBit(values.edx, 8);
    }

    if (cpu.maxExtendedLeaf >= 0x80000004U) {
        std::array<int, 12> brandValues = {};
        for (int index = 0; index < 3; ++index) {
            const CpuidRegisters values = Cpuid(static_cast<int>(0x80000002U + index));
            brandValues[index * 4 + 0] = values.eax;
            brandValues[index * 4 + 1] = values.ebx;
            brandValues[index * 4 + 2] = values.ecx;
            brandValues[index * 4 + 3] = values.edx;
        }
        cpu.brand = Trim(std::string(reinterpret_cast<const char*>(brandValues.data()), 48));
    }
    if (cpu.brand.empty()) {
        cpu.brand = "(not available)";
    }
    return cpu;
}

std::string ArchitectureName(WORD architecture) {
    switch (architecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        return "x64";
    case PROCESSOR_ARCHITECTURE_ARM64:
        return "ARM64";
    case PROCESSOR_ARCHITECTURE_INTEL:
        return "x86";
    case PROCESSOR_ARCHITECTURE_ARM:
        return "ARM";
    default:
        return "unknown";
    }
}

SystemInfo ReadSystemInfo() {
    SystemInfo system;
    MEMORYSTATUSEX memory = {};
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory)) {
        system.memoryDetected = true;
        system.ramBytes = memory.ullTotalPhys;
    }

    OSVERSIONINFOW version = {};
    version.dwOSVersionInfoSize = sizeof(version);
    using RtlGetVersionFunction = LONG(WINAPI*)(OSVERSIONINFOW*);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto rtlGetVersion = ntdll == nullptr
        ? nullptr
        : reinterpret_cast<RtlGetVersionFunction>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (rtlGetVersion != nullptr && rtlGetVersion(&version) == 0) {
        std::ostringstream out;
        out << "Windows " << version.dwMajorVersion << "." << version.dwMinorVersion
            << " build " << version.dwBuildNumber;
        system.windowsVersion = out.str();
    } else {
        version = {};
        version.dwOSVersionInfoSize = sizeof(version);
#pragma warning(push)
#pragma warning(disable : 4996)
        const BOOL versionDetected = GetVersionExW(&version);
#pragma warning(pop)
        if (versionDetected) {
            std::ostringstream out;
            out << "Windows " << version.dwMajorVersion << "." << version.dwMinorVersion
                << " build " << version.dwBuildNumber << " (reported by Windows)";
            system.windowsVersion = out.str();
        } else {
            system.windowsVersion = "Windows version unavailable";
        }
    }

    SYSTEM_INFO nativeSystem = {};
    GetNativeSystemInfo(&nativeSystem);
    system.osArchitecture = ArchitectureName(nativeSystem.wProcessorArchitecture);
#if defined(_WIN64)
    system.processArchitecture = "x64";
#elif defined(_M_ARM64)
    system.processArchitecture = "ARM64";
#else
    system.processArchitecture = "x86";
#endif
    return system;
}

std::string InterfaceTypeName(ULONG type) {
    switch (type) {
    case IF_TYPE_ETHERNET_CSMACD:
        return "Ethernet";
    case IF_TYPE_IEEE80211:
        return "Wi-Fi";
    case IF_TYPE_SOFTWARE_LOOPBACK:
        return "Software loopback";
    case IF_TYPE_TUNNEL:
        return "Tunnel";
    default:
        return "Other (" + std::to_string(type) + ")";
    }
}

std::string VendorHint(const std::string& description) {
    const std::string lower = LowerAscii(description);
    const std::vector<std::pair<std::string, std::string>> vendors = {
        {"intel", "Intel"},       {"realtek", "Realtek"}, {"broadcom", "Broadcom"},
        {"qualcomm", "Qualcomm"}, {"mediatek", "MediaTek"}, {"vmware", "VMware"},
        {"hyper-v", "Hyper-V"},   {"microsoft", "Microsoft"}, {"virtualbox", "VirtualBox"}
    };
    for (const auto& vendor : vendors) {
        if (lower.find(vendor.first) != std::string::npos) {
            return vendor.second;
        }
    }
    return "Unknown";
}

bool LooksVirtual(const std::string& description) {
    return ContainsAny(description, {
        "virtual", "vmware", "hyper-v", "vethernet", "virtualbox", "loopback",
        "tunnel", "tap-", "vpn", "wireguard", "wintun", "bluetooth"
    });
}

NetworkInfo ReadNetworkInfo(bool requested) {
    NetworkInfo network;
    network.requested = requested;
    if (!requested) {
        network.kdnetHint = "NOT VERIFIED";
        return network;
    }

    ULONG size = 0;
    constexpr ULONG flags =
        GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
        GAA_FLAG_SKIP_DNS_SERVER;
    ULONG status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
    if (status != ERROR_BUFFER_OVERFLOW || size == 0) {
        return network;
    }

    std::vector<unsigned char> buffer(size);
    auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addresses, &size);
    if (status != NO_ERROR) {
        return network;
    }
    network.detected = true;

    for (auto* adapter = addresses; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->IfType == IF_TYPE_IEEE80211) {
            network.wifiPresent = true;
        }
        if (adapter->IfType != IF_TYPE_ETHERNET_CSMACD) {
            continue;
        }

        AdapterInfo info;
        info.description = WideToUtf8(adapter->Description);
        if (info.description.empty()) {
            info.description = "(description unavailable)";
        }
        info.interfaceType = InterfaceTypeName(adapter->IfType);
        info.vendorHint = VendorHint(info.description);
        info.appearsEthernet = true;
        info.likelyPhysical = !LooksVirtual(info.description);
        network.adapters.push_back(info);

        if (info.likelyPhysical) {
            network.ethernetPresent = true;
            if (info.vendorHint == "Intel") {
                network.intelEthernetPresent = true;
            }
        }
    }

    if (network.intelEthernetPresent) {
        network.kdnetHint = "GOOD";
    } else if (network.ethernetPresent) {
        network.kdnetHint = "MAYBE";
    } else {
        network.kdnetHint = "WEAK";
    }
    return network;
}

std::string Timestamp() {
    SYSTEMTIME time = {};
    GetLocalTime(&time);
    std::ostringstream out;
    out << std::setfill('0')
        << std::setw(4) << time.wYear << "-"
        << std::setw(2) << time.wMonth << "-"
        << std::setw(2) << time.wDay << " "
        << std::setw(2) << time.wHour << ":"
        << std::setw(2) << time.wMinute << ":"
        << std::setw(2) << time.wSecond << " local time";
    return out.str();
}

CheckResult RunChecks(const Options& options) {
    CheckResult result;
    result.timestamp = Timestamp();
    result.cpu = ReadCpuInfo();
    result.system = ReadSystemInfo();
    result.network = ReadNetworkInfo(options.network);

    if (!result.cpu.detected || !result.system.memoryDetected ||
        (result.network.requested && !result.network.detected)) {
        result.verdict = "INCONCLUSIVE";
        result.recommendation = "inconclusive";
        result.warnings.push_back("One or more requested checks could not be completed.");
        return result;
    }
    if (!result.cpu.isIntel) {
        result.verdict = "FAIL";
        result.recommendation = "avoid for Intel PT";
        result.warnings.push_back("CPU vendor is not GenuineIntel.");
        return result;
    }
    if (!result.cpu.hasLeaf7 || !result.cpu.intelPt) {
        result.verdict = "FAIL";
        result.recommendation = "avoid for Intel PT";
        result.warnings.push_back("Intel Processor Trace CPUID support bit is missing.");
        return result;
    }

    if (result.system.ramBytes < kEightGiB) {
        result.warnings.push_back("RAM is below the recommended 8 GB.");
    }
    if (!result.network.requested) {
        result.warnings.push_back("Network adapter enumeration was skipped.");
    } else if (!result.network.ethernetPresent) {
        result.warnings.push_back("No likely physical Ethernet adapter was found.");
    }
    if (result.network.requested && result.network.kdnetHint != "GOOD") {
        result.warnings.push_back("KDNET hint is " + result.network.kdnetHint + ", not GOOD.");
    }
    if (result.cpu.hypervisorPresent) {
        result.warnings.push_back("Hypervisor-present bit is set; CPU results may reflect a virtual machine or hypervisor.");
    }

    if (result.warnings.empty()) {
        result.verdict = "PASS";
        result.recommendation = "suitable";
    } else {
        result.verdict = "WARN";
        result.recommendation = "probably suitable with warnings";
    }
    return result;
}

std::string YesNo(bool value) {
    return value ? "YES" : "NO";
}

double RamGiB(std::uint64_t bytes) {
    return static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0);
}

std::string FormatRam(const SystemInfo& system) {
    if (!system.memoryDetected) {
        return "unavailable";
    }
    std::ostringstream out;
    out << std::fixed << std::setprecision(1) << RamGiB(system.ramBytes) << " GB";
    return out.str();
}

std::string BuildReport(const CheckResult& result, bool verbose) {
    std::ostringstream out;
    out << kPrivacyNote << "\n\n";
    out << "Tool: " << kToolName << "\n";
    out << "Version: " << kToolVersion << "\n";
    out << "Timestamp: " << result.timestamp << "\n";
    out << "Overall verdict: " << result.verdict << "\n";
    out << "Recommendation: " << result.recommendation << "\n\n";

    out << "[CPU]\n";
    out << "CPU vendor: " << result.cpu.vendor << "\n";
    out << "CPU brand: " << result.cpu.brand << "\n";
    out << "CPU vendor is GenuineIntel: " << YesNo(result.cpu.isIntel) << "\n";
    out << "CPUID max basic leaf: " << FormatLeaf(result.cpu.maxBasicLeaf) << "\n";
    out << "CPUID max extended leaf: " << FormatLeaf(result.cpu.maxExtendedLeaf) << "\n";
    out << "Intel Processor Trace: " << YesNo(result.cpu.intelPt) << "\n";
    out << "CPUID leaf 7 subleaf 0: "
        << (result.cpu.hasLeaf7 ? FormatRegisters(result.cpu.leaf7) : "not available") << "\n";
    out << "CPUID leaf 0x14 subleaf 0: "
        << (result.cpu.hasLeaf14 ? FormatRegisters(result.cpu.leaf14) : "not available") << "\n";
    out << "VMX: " << YesNo(result.cpu.vmx) << "\n";
    out << "EPT: not checked in v1\n";
    out << "EPT note: EPT cannot be fully confirmed from basic user-mode CPUID checks alone "
           "without additional VMX capability MSR handling.\n";
    out << "RDTSCP: " << YesNo(result.cpu.rdtscp) << "\n";
    out << "Invariant TSC: " << YesNo(result.cpu.invariantTsc) << "\n";
    out << "AES-NI: " << YesNo(result.cpu.aesNi) << "\n";
    out << "AVX: " << YesNo(result.cpu.avx) << "\n";
    out << "Hypervisor-present: " << YesNo(result.cpu.hypervisorPresent) << "\n";
    if (verbose) {
        out << "CPUID leaf 1 raw: "
            << (result.cpu.hasLeaf1 ? FormatRegisters(result.cpu.leaf1) : "not available") << "\n";
        for (const auto& subleaf : result.cpu.ptSubleaves) {
            out << "CPUID leaf 0x14 subleaf " << subleaf.first << ": "
                << FormatRegisters(subleaf.second) << "\n";
        }
    }

    out << "\n[System]\n";
    out << "RAM: " << FormatRam(result.system) << "\n";
    out << "Windows version: " << result.system.windowsVersion << "\n";
    out << "OS architecture: " << result.system.osArchitecture << "\n";
    out << "Process architecture: " << result.system.processArchitecture << "\n";

    out << "\n[Network]\n";
    if (!result.network.requested) {
        out << "Network adapter enumeration: skipped by --no-network\n";
    } else if (!result.network.detected) {
        out << "Network adapter enumeration: unavailable\n";
    } else if (result.network.adapters.empty()) {
        out << "Ethernet adapters: none found\n";
    } else {
        out << "Ethernet adapters:\n";
        for (const auto& adapter : result.network.adapters) {
            out << "- Description: " << adapter.description << "\n";
            out << "  Interface type: " << adapter.interfaceType << "\n";
            out << "  Appears Ethernet: " << YesNo(adapter.appearsEthernet) << "\n";
            out << "  Likely physical: " << YesNo(adapter.likelyPhysical) << "\n";
            out << "  Vendor hint: " << adapter.vendorHint << "\n";
        }
    }
    out << "Physical Ethernet present: " << YesNo(result.network.ethernetPresent) << "\n";
    out << "Intel physical Ethernet present: " << YesNo(result.network.intelEthernetPresent) << "\n";
    out << "KDNET hint: " << result.network.kdnetHint << "\n";
    out << "KDNET final support: NOT VERIFIED\n";
    out << "Final KDNET support is not verified by this tool. Verify with kdnet.exe and the "
           "matching VerifiedNICList.xml from Windows Debugging Tools.\n";

    if (!result.warnings.empty()) {
        out << "\n[Warnings]\n";
        for (const auto& warning : result.warnings) {
            out << "- " << warning << "\n";
        }
    }
    return out.str();
}

std::string JsonEscape(const std::string& input) {
    std::ostringstream out;
    for (const unsigned char ch : input) {
        switch (ch) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (ch < 0x20) {
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                    << static_cast<int>(ch) << std::dec;
            } else {
                out << ch;
            }
        }
    }
    return out.str();
}

std::string JsonString(const std::string& value) {
    return "\"" + JsonEscape(value) + "\"";
}

std::string JsonBool(bool value) {
    return value ? "true" : "false";
}

std::string BuildJson(const CheckResult& result) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"tool\": " << JsonString(kToolName) << ",\n";
    out << "  \"version\": " << JsonString(kToolVersion) << ",\n";
    out << "  \"timestamp\": " << JsonString(result.timestamp) << ",\n";
    out << "  \"verdict\": " << JsonString(result.verdict) << ",\n";
    out << "  \"recommendation\": " << JsonString(result.recommendation) << ",\n";
    out << "  \"cpu\": {\n";
    out << "    \"vendor\": " << JsonString(result.cpu.vendor) << ",\n";
    out << "    \"brand\": " << JsonString(result.cpu.brand) << ",\n";
    out << "    \"is_intel\": " << JsonBool(result.cpu.isIntel) << ",\n";
    out << "    \"intel_pt\": " << JsonBool(result.cpu.intelPt) << ",\n";
    out << "    \"vmx\": " << JsonBool(result.cpu.vmx) << ",\n";
    out << "    \"rdtscp\": " << JsonBool(result.cpu.rdtscp) << ",\n";
    out << "    \"invariant_tsc\": " << JsonBool(result.cpu.invariantTsc) << ",\n";
    out << "    \"aes_ni\": " << JsonBool(result.cpu.aesNi) << ",\n";
    out << "    \"avx\": " << JsonBool(result.cpu.avx) << ",\n";
    out << "    \"hypervisor_present\": " << JsonBool(result.cpu.hypervisorPresent) << "\n";
    out << "  },\n";
    out << "  \"system\": {\n";
    out << "    \"ram_gb\": " << std::fixed << std::setprecision(1)
        << RamGiB(result.system.ramBytes) << ",\n";
    out << "    \"windows_version\": " << JsonString(result.system.windowsVersion) << ",\n";
    out << "    \"os_architecture\": " << JsonString(result.system.osArchitecture) << ",\n";
    out << "    \"process_architecture\": " << JsonString(result.system.processArchitecture) << "\n";
    out << "  },\n";
    out << "  \"network\": {\n";
    out << "    \"enumeration_requested\": " << JsonBool(result.network.requested) << ",\n";
    out << "    \"enumeration_succeeded\": " << JsonBool(result.network.detected) << ",\n";
    out << "    \"ethernet_present\": " << JsonBool(result.network.ethernetPresent) << ",\n";
    out << "    \"intel_ethernet_present\": " << JsonBool(result.network.intelEthernetPresent) << ",\n";
    out << "    \"kdnet_hint\": " << JsonString(result.network.kdnetHint) << ",\n";
    out << "    \"kdnet_final_support\": \"NOT VERIFIED\",\n";
    out << "    \"adapters\": [";
    for (std::size_t index = 0; index < result.network.adapters.size(); ++index) {
        const auto& adapter = result.network.adapters[index];
        out << (index == 0 ? "\n" : ",\n");
        out << "      {\n";
        out << "        \"description\": " << JsonString(adapter.description) << ",\n";
        out << "        \"interface_type\": " << JsonString(adapter.interfaceType) << ",\n";
        out << "        \"vendor_hint\": " << JsonString(adapter.vendorHint) << ",\n";
        out << "        \"appears_ethernet\": " << JsonBool(adapter.appearsEthernet) << ",\n";
        out << "        \"likely_physical\": " << JsonBool(adapter.likelyPhysical) << "\n";
        out << "      }";
    }
    if (!result.network.adapters.empty()) {
        out << "\n    ";
    }
    out << "]\n";
    out << "  }\n";
    out << "}\n";
    return out.str();
}

std::wstring ExecutableDirectory() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            return L"";
        }
        if (length < buffer.size() - 1) {
            std::wstring path(buffer.data(), length);
            const std::size_t separator = path.find_last_of(L"\\/");
            return separator == std::wstring::npos ? L"" : path.substr(0, separator + 1);
        }
        buffer.resize(buffer.size() * 2);
    }
}

bool WriteUtf8File(const std::wstring& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        return false;
    }
    file.write(content.data(), static_cast<std::streamsize>(content.size()));
    return file.good();
}

bool SaveReport(const std::string& report) {
    const std::wstring executableDirectory = ExecutableDirectory();
    if (!executableDirectory.empty() &&
        WriteUtf8File(executableDirectory + kReportFileName, report)) {
        return true;
    }
    return WriteUtf8File(kReportFileName, report);
}

std::string EthernetSummary(const NetworkInfo& network) {
    if (!network.requested) {
        return "NOT CHECKED";
    }
    if (!network.detected) {
        return "NOT AVAILABLE";
    }
    if (network.intelEthernetPresent) {
        return "Intel physical Ethernet found";
    }
    if (network.ethernetPresent) {
        return "physical Ethernet found";
    }
    return "no physical Ethernet found";
}

std::wstring BuildPopup(const CheckResult& result, bool reportSaved) {
    std::ostringstream out;
    out << "RESULT: " << result.verdict << "\n";
    out << "CPU: " << result.cpu.brand << "\n";
    out << "Intel Processor Trace: " << YesNo(result.cpu.intelPt) << "\n";
    out << "RAM: " << FormatRam(result.system) << "\n";
    out << "Ethernet: " << EthernetSummary(result.network) << "\n";
    out << "KDNET hint: " << result.network.kdnetHint << "\n\n";
    if (reportSaved) {
        out << "A detailed report was saved as hw-report.txt\n";
    } else {
        out << "WARNING: the detailed report could not be saved.\n";
    }
    out << "Please send a screenshot of this window or the report file to the buyer.";
    return Utf8ToWide(out.str());
}

void ShowPopup(const CheckResult& result, bool reportSaved) {
    UINT icon = MB_ICONWARNING;
    if (result.verdict == "PASS") {
        icon = MB_ICONINFORMATION;
    } else if (result.verdict == "FAIL") {
        icon = MB_ICONERROR;
    }
    MessageBoxW(nullptr, BuildPopup(result, reportSaved).c_str(), L"PC Hardware Check",
                MB_OK | icon | MB_SETFOREGROUND);
}

void PrintHelp() {
    std::cout
        << "PC Hardware Check " << kToolVersion << "\n\n"
        << "Safely checks local CPU, memory, OS, and network-adapter capability metadata.\n"
        << "It does not upload data, read personal files, or change the system.\n\n"
        << "Sellers can simply double-click hwcheck.exe, then send a screenshot\n"
        << "of the popup or the hw-report.txt file to the buyer.\n\n"
        << "Options:\n"
        << "  --console     Print the detailed report and do not show a dialog.\n"
        << "  --json        Print JSON and do not show a dialog.\n"
        << "  --verbose     Include additional raw CPUID details in the report.\n"
        << "  --no-network  Skip network adapter enumeration.\n"
        << "  --no-dialog   Suppress the popup dialog.\n"
        << "  --help        Show this help text.\n";
}

Options ParseOptions(int argc, wchar_t* argv[], bool& valid) {
    Options options;
    valid = true;
    for (int index = 1; index < argc; ++index) {
        const std::wstring argument = argv[index];
        if (argument == L"--console") {
            options.console = true;
            options.dialog = false;
        } else if (argument == L"--json") {
            options.json = true;
            options.dialog = false;
        } else if (argument == L"--verbose") {
            options.verbose = true;
        } else if (argument == L"--no-network") {
            options.network = false;
        } else if (argument == L"--no-dialog") {
            options.dialog = false;
        } else if (argument == L"--help" || argument == L"-h" || argument == L"/?") {
            options.help = true;
            options.dialog = false;
        } else {
            std::cerr << "Unknown option: " << WideToUtf8(argument.c_str()) << "\n\n";
            valid = false;
        }
    }
    if (options.console && options.json) {
        std::cerr << "--console and --json cannot be used together.\n\n";
        valid = false;
    }
    return options;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    bool valid = false;
    const Options options = ParseOptions(argc, argv, valid);
    if (!valid || options.help) {
        PrintHelp();
        return valid ? 0 : 2;
    }

    const CheckResult result = RunChecks(options);
    const std::string report = BuildReport(result, options.verbose);
    const bool reportSaved = SaveReport(report);

    if (options.json) {
        std::cout << BuildJson(result);
    } else if (options.console) {
        std::cout << report;
        if (!reportSaved) {
            std::cerr << "\nWARNING: the detailed report could not be saved.\n";
        }
    }
    if (options.dialog) {
        ShowPopup(result, reportSaved);
    }
    return result.verdict == "FAIL" ? 1 : 0;
}
