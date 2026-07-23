// ProcessorTraceModule Hardware Check
// Build with MSVC:
//   cl /nologo /EHsc /std:c++17 /W4 /DUNICODE /D_UNICODE src/hwcheck/main.cpp /link user32.lib
// Required Windows library: user32.lib

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <intrin.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")

namespace {

constexpr const char* kToolName = "hwcheck";
constexpr const char* kToolVersion = "1.1.0";
constexpr const wchar_t* kReportFileName = L"hw-report.txt";
constexpr const char* kPrivacyNote =
    "This tool only reads CPU capability metadata required by ProcessorTraceModule. "
    "It does not upload data, read personal files, or change the system.";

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
    bool hasLeaf7 = false;
    bool hasLeaf14 = false;
    bool isIntel = false;
    bool processorTrace = false;
    bool topaOutput = false;
    bool cr3Filter = false;
    bool topaMultipleEntries = false;
    CpuidRegisters leaf7;
    CpuidRegisters leaf14;
};

struct Options {
    bool console = false;
    bool json = false;
    bool verbose = false;
    bool dialog = true;
    bool help = false;
};

struct CheckResult {
    CpuInfo cpu;
    std::string timestamp;
    std::string verdict;
    std::string recommendation;
    bool moduleRequirementsAvailable = false;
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
    const std::size_t first = withoutTerminator.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return "";
    }
    const std::size_t last = withoutTerminator.find_last_not_of(" \t\r\n");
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
    const int count = MultiByteToWideChar(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0) {
        return L"";
    }
    std::wstring output(static_cast<std::size_t>(count), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), output.data(), count);
    return output;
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
    if (static_cast<unsigned int>(extended0.eax) >= 0x80000004U) {
        int brandValues[12] = {};
        for (int index = 0; index < 3; ++index) {
            const CpuidRegisters values = Cpuid(static_cast<int>(0x80000002U + index));
            brandValues[index * 4 + 0] = values.eax;
            brandValues[index * 4 + 1] = values.ebx;
            brandValues[index * 4 + 2] = values.ecx;
            brandValues[index * 4 + 3] = values.edx;
        }
        cpu.brand = Trim(std::string(reinterpret_cast<const char*>(brandValues), 48));
    }
    if (cpu.brand.empty()) {
        cpu.brand = "(not available)";
    }

    if (cpu.maxBasicLeaf >= 7) {
        cpu.hasLeaf7 = true;
        cpu.leaf7 = Cpuid(7, 0);
        // CPUID.(EAX=7, ECX=0):EBX[25] reports Intel Processor Trace.
        cpu.processorTrace = HasBit(cpu.leaf7.ebx, 25);
    }

    if (cpu.processorTrace && cpu.maxBasicLeaf >= 0x14) {
        cpu.hasLeaf14 = true;
        cpu.leaf14 = Cpuid(0x14, 0);
        // ProcessorTraceModule requires all three capabilities below:
        // EBX[0] CR3 filtering, ECX[0] ToPA output, ECX[1] multi-entry ToPA.
        cpu.cr3Filter = HasBit(cpu.leaf14.ebx, 0);
        cpu.topaOutput = HasBit(cpu.leaf14.ecx, 0);
        cpu.topaMultipleEntries = HasBit(cpu.leaf14.ecx, 1);
    }
    return cpu;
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

CheckResult EvaluateCpu(const CpuInfo& cpu, const std::string& timestamp) {
    CheckResult result;
    result.timestamp = timestamp;
    result.cpu = cpu;

    if (!result.cpu.detected) {
        result.verdict = "INCONCLUSIVE";
        result.recommendation = "CPU capability detection failed";
        return result;
    }

    result.moduleRequirementsAvailable =
        result.cpu.isIntel &&
        result.cpu.processorTrace &&
        result.cpu.topaOutput &&
        result.cpu.cr3Filter &&
        result.cpu.topaMultipleEntries;

    if (result.moduleRequirementsAvailable) {
        result.verdict = "PASS";
        result.recommendation = "Required ProcessorTraceModule CPU features are available";
    } else {
        result.verdict = "FAIL";
        result.recommendation = "One or more required ProcessorTraceModule CPU features are unavailable";
    }
    return result;
}

CheckResult RunChecks() {
    return EvaluateCpu(ReadCpuInfo(), Timestamp());
}

const char* Availability(bool value) {
    return value ? "AVAILABLE" : "UNAVAILABLE";
}

std::string BuildReport(const CheckResult& result, bool verbose) {
    std::ostringstream out;
    out << kPrivacyNote << "\n\n";
    out << "Tool: " << kToolName << "\n";
    out << "Version: " << kToolVersion << "\n";
    out << "Timestamp: " << result.timestamp << "\n";
    out << "RESULT: " << result.verdict << "\n";
    out << "ProcessorTraceModule requirements available: "
        << (result.moduleRequirementsAvailable ? "YES" : "NO") << "\n";
    out << "Recommendation: " << result.recommendation << "\n\n";

    out << "[Required CPU capabilities]\n";
    out << "GenuineIntel CPU: " << Availability(result.cpu.isIntel) << "\n";
    out << "Intel Processor Trace: " << Availability(result.cpu.processorTrace) << "\n";
    out << "ToPA output: " << Availability(result.cpu.topaOutput) << "\n";
    out << "CR3 filtering: " << Availability(result.cpu.cr3Filter) << "\n";
    out << "Multi-entry ToPA: " << Availability(result.cpu.topaMultipleEntries) << "\n";

    if (verbose) {
        out << "\n[Raw CPUID evidence]\n";
        out << "CPU vendor: " << result.cpu.vendor << "\n";
        out << "CPU brand: " << result.cpu.brand << "\n";
        out << "CPUID leaf 7 subleaf 0: "
            << (result.cpu.hasLeaf7 ? FormatRegisters(result.cpu.leaf7) : "not available") << "\n";
        out << "CPUID leaf 0x14 subleaf 0: "
            << (result.cpu.hasLeaf14 ? FormatRegisters(result.cpu.leaf14) : "not available") << "\n";
    }

    out << "\nOnly the CPU feature gates enforced by ProcessorTraceModule::Initialize are listed.\n";
    out << "Driver loading, MSR access, Windows build support, and runtime resource allocation "
           "cannot be verified by this user-mode tool.\n";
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

const char* JsonBool(bool value) {
    return value ? "true" : "false";
}

std::string BuildJson(const CheckResult& result) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"tool\": " << JsonString(kToolName) << ",\n";
    out << "  \"version\": " << JsonString(kToolVersion) << ",\n";
    out << "  \"timestamp\": " << JsonString(result.timestamp) << ",\n";
    out << "  \"verdict\": " << JsonString(result.verdict) << ",\n";
    out << "  \"processor_trace_module_requirements_available\": "
        << JsonBool(result.moduleRequirementsAvailable) << ",\n";
    out << "  \"required_cpu_capabilities\": {\n";
    out << "    \"genuine_intel\": " << JsonBool(result.cpu.isIntel) << ",\n";
    out << "    \"intel_processor_trace\": " << JsonBool(result.cpu.processorTrace) << ",\n";
    out << "    \"topa_output\": " << JsonBool(result.cpu.topaOutput) << ",\n";
    out << "    \"cr3_filtering\": " << JsonBool(result.cpu.cr3Filter) << ",\n";
    out << "    \"topa_multiple_entries\": " << JsonBool(result.cpu.topaMultipleEntries) << "\n";
    out << "  }\n";
    out << "}\n";
    return out.str();
}

std::wstring ExecutableDirectory() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const DWORD length = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            return L"";
        }
        if (length < buffer.size() - 1) {
            const std::wstring path(buffer.data(), length);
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

std::wstring BuildPopup(const CheckResult& result, bool reportSaved) {
    std::ostringstream out;
    out << "RESULT: " << result.verdict << "\n";
    out << "ProcessorTraceModule requirements: "
        << (result.moduleRequirementsAvailable ? "AVAILABLE" : "UNAVAILABLE") << "\n";
    out << "Intel Processor Trace: " << Availability(result.cpu.processorTrace) << "\n";
    out << "ToPA output: " << Availability(result.cpu.topaOutput) << "\n";
    out << "CR3 filtering: " << Availability(result.cpu.cr3Filter) << "\n";
    out << "Multi-entry ToPA: " << Availability(result.cpu.topaMultipleEntries) << "\n\n";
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
        << "ProcessorTraceModule Hardware Check " << kToolVersion << "\n\n"
        << "Safely checks only the CPU capabilities required by ProcessorTraceModule.\n"
        << "It does not upload data, read personal files, or change the system.\n\n"
        << "Sellers can simply double-click hwcheck.exe, then send a screenshot\n"
        << "of the popup or the hw-report.txt file to the buyer.\n\n"
        << "Options:\n"
        << "  --console     Print the report and do not show a dialog.\n"
        << "  --json        Print JSON and do not show a dialog.\n"
        << "  --verbose     Include raw CPUID evidence in the report.\n"
        << "  --no-network  Compatibility option; network checks are never performed.\n"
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
        } else if (argument == L"--verbose" || argument == L"--no-network") {
            options.verbose = options.verbose || argument == L"--verbose";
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

    const CheckResult result = RunChecks();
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
    if (result.verdict == "FAIL") {
        return 1;
    }
    return result.verdict == "INCONCLUSIVE" ? 2 : 0;
}
