#include "hwid_utils.h"
#include "crypto_utils.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <intrin.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sysinfo.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif
#endif

namespace sls {

namespace {

std::string toLowerTrim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) end--;
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

std::string trimLine(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) end--;
    return s.substr(start, end - start);
}

#ifndef _WIN32
std::string readSmallFile(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs.good()) return "";
    std::string line;
    std::getline(ifs, line);
    return trimLine(line);
}

std::string readWholeFileLimited(const std::string& path, size_t maxBytes = 65536) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.good()) return "";
    std::string buf(maxBytes, '\0');
    ifs.read(&buf[0], static_cast<std::streamsize>(maxBytes));
    buf.resize(static_cast<size_t>(ifs.gcount()));
    return buf;
}

bool pathExists(const std::string& path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0;
}
#endif

bool isOemDummyString(const std::string& raw) {
    const std::string lower = toLowerTrim(raw);
    if (lower.size() < 2) return true;
    if (isForbiddenHardwarePlaceholder(lower)) return true;

    static const std::set<std::string> kOemDummies = {
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "system serial number",
        "system product name",
        "system manufacturer",
        "not specified",
        "not applicable",
        "n/a",
        "na",
        "oem",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        "invalid",
        "empty",
        "chassis serial number",
        "board serial number"
    };
    if (kOemDummies.count(lower) > 0) return true;

    // Reject strings consisting solely of repeated '0', 'f', '-', ':' or spaces
    bool allTrivial = true;
    for (char c : lower) {
        if (c != '0' && c != 'f' && c != '-' && c != ':' && c != ' ') {
            allTrivial = false;
            break;
        }
    }
    return allTrivial;
}

void addComponentIfValid(
    std::vector<HwidComponent>& components,
    const std::string& type,
    const std::string& rawValue) {
    const std::string cleaned = trimLine(rawValue);
    if (cleaned.size() < 2 || cleaned.size() > 512) return;
    if (isOemDummyString(cleaned)) return;

    for (const auto& existing : components) {
        if (existing.type == type) return;
    }

    HwidComponent comp;
    comp.type = type;
    comp.value = cleaned;
    comp.hash = sha256Hex(type + ":" + cleaned);
    components.push_back(std::move(comp));
}

} // namespace

bool isForbiddenHardwarePlaceholder(const std::string& value) {
    const std::string lower = toLowerTrim(value);
    static const std::set<std::string> kForbidden = {
        "placeholder_hwid",
        "admin_hwid_placeholder",
        "default_hwid",
        "00000000",
        "ffffffff",
        "unknown",
        "none",
        "null"
    };
    return kForbidden.count(lower) > 0;
}

HardwareProfile collectHardwareProfile() {
    HardwareProfile profile;

    unsigned int hwThreads = std::thread::hardware_concurrency();
    profile.cores = hwThreads > 0 ? static_cast<int64_t>(hwThreads) : 1;

#ifdef _WIN32
    profile.platform = "windows";

    // Computer name
    char hostBuf[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD hostLen = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameA(hostBuf, &hostLen) && hostLen > 0) {
        hostBuf[std::min<DWORD>(hostLen, MAX_COMPUTERNAME_LENGTH)] = '\0';
        profile.machineName = hostBuf;
    } else {
        profile.machineName = "windows-host";
    }
    profile.osInfo = "Windows";

    // Memory
    MEMORYSTATUSEX memStatus{};
    memStatus.dwLength = sizeof(memStatus);
    if (GlobalMemoryStatusEx(&memStatus)) {
        profile.memoryBytes = static_cast<int64_t>(memStatus.ullTotalPhys);
    }

    // System disk size
    ULARGE_INTEGER totalBytes{};
    if (GetDiskFreeSpaceExA("C:\\", nullptr, &totalBytes, nullptr)) {
        profile.diskBytes = static_cast<int64_t>(totalBytes.QuadPart);
    }

    // os_machine_id via HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid (explicit NUL termination!)
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Cryptography",
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &hKey) == ERROR_SUCCESS) {
        char guidBuf[256];
        DWORD bufSize = static_cast<DWORD>(sizeof(guidBuf) - 1);
        DWORD regType = 0;
        if (RegQueryValueExA(
                hKey, "MachineGuid", nullptr, &regType,
                reinterpret_cast<LPBYTE>(guidBuf), &bufSize) == ERROR_SUCCESS &&
            (regType == REG_SZ || regType == REG_EXPAND_SZ)) {
            size_t safeLen = std::min<size_t>(bufSize, sizeof(guidBuf) - 1);
            guidBuf[safeLen] = '\0';
            addComponentIfValid(profile.components, "os_machine_id", std::string(guidBuf));
        }
        RegCloseKey(hKey);
    }

    // CPU ID via __cpuid
    int cpuInfo[4] = {0, 0, 0, 0};
    __cpuid(cpuInfo, 0);
    char vendor[13] = {};
    std::memcpy(vendor, &cpuInfo[1], 4);
    std::memcpy(vendor + 4, &cpuInfo[3], 4);
    std::memcpy(vendor + 8, &cpuInfo[2], 4);
    vendor[12] = '\0';
    int sigInfo[4] = {0, 0, 0, 0};
    __cpuid(sigInfo, 1);
    if ((static_cast<unsigned int>(sigInfo[2]) & (1u << 31)) != 0) {
        profile.isVm = true;
    }
    std::ostringstream cpuOss;
    cpuOss << vendor << ":" << std::hex << sigInfo[0] << ":" << (sigInfo[3] & 0x0FFFFFFF);
    addComponentIfValid(profile.components, "cpu_id", cpuOss.str());

    // Volume serial
    DWORD volSerial = 0;
    if (GetVolumeInformationA("C:\\", nullptr, 0, &volSerial, nullptr, nullptr, nullptr, 0) &&
        volSerial != 0) {
        std::ostringstream diskOss;
        diskOss << std::hex << volSerial;
        addComponentIfValid(profile.components, "disk", diskOss.str());
    }

    // Non-virtual MAC addresses via GetAdaptersAddresses
    ULONG outBufLen = 16384;
    std::vector<uint8_t> addrBuf(outBufLen);
    auto* adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(addrBuf.data());
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, adapters, &outBufLen) == ERROR_BUFFER_OVERFLOW) {
        addrBuf.resize(outBufLen);
        adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(addrBuf.data());
    }
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, adapters, &outBufLen) == NO_ERROR) {
        std::vector<std::string> macs;
        for (auto* cur = adapters; cur != nullptr; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->PhysicalAddressLength != 6) continue;
            std::string mac = hexEncode(cur->PhysicalAddress, 6);
            if (mac != "000000000000" && mac != "ffffffffffff") {
                macs.push_back(mac);
            }
        }
        std::sort(macs.begin(), macs.end());
        macs.erase(std::unique(macs.begin(), macs.end()), macs.end());
        if (!macs.empty()) {
            std::ostringstream macOss;
            for (size_t i = 0; i < macs.size(); ++i) {
                if (i > 0) macOss << ",";
                macOss << macs[i];
            }
            addComponentIfValid(profile.components, "mac", macOss.str());
        }
    }
#else
#ifdef __APPLE__
    profile.platform = "darwin";
#elif defined(__linux__)
    profile.platform = "linux";
#else
    profile.platform = "unix";
#endif

    // Hostname
    char hostBuf[256] = {};
    if (gethostname(hostBuf, sizeof(hostBuf) - 1) == 0) {
        hostBuf[sizeof(hostBuf) - 1] = '\0';
        profile.machineName = trimLine(hostBuf);
    }
    if (profile.machineName.empty()) {
        profile.machineName = "posix-host";
    }

    // OS info via uname + /etc/os-release
    struct utsname uts{};
    if (uname(&uts) == 0) {
        profile.osInfo = std::string(uts.sysname) + " " + uts.release + " " + uts.machine;
    } else {
        profile.osInfo = profile.platform;
    }

    // Cores fallback via sysconf
    long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    if (nprocs > 0) {
        profile.cores = static_cast<int64_t>(nprocs);
    }

    // Memory bytes
#ifdef __linux__
    struct sysinfo si{};
    if (sysinfo(&si) == 0 && si.totalram > 0) {
        profile.memoryBytes = static_cast<int64_t>(
            static_cast<uint64_t>(si.totalram) * static_cast<uint64_t>(si.mem_unit));
    } else {
        std::ifstream memf("/proc/meminfo");
        std::string line;
        while (std::getline(memf, line)) {
            if (line.rfind("MemTotal:", 0) == 0) {
                std::istringstream iss(line.substr(9));
                int64_t kb = 0;
                if (iss >> kb && kb > 0) {
                    profile.memoryBytes = kb * 1024;
                }
                break;
            }
        }
    }
#endif

    // Disk bytes on root filesystem
    struct statvfs vfs{};
    if (statvfs("/", &vfs) == 0) {
        profile.diskBytes = static_cast<int64_t>(
            static_cast<uint64_t>(vfs.f_blocks) * static_cast<uint64_t>(vfs.f_frsize));
    }

    // 1. os_machine_id
    std::string machineId = readSmallFile("/etc/machine-id");
    if (machineId.empty()) {
        machineId = readSmallFile("/var/lib/dbus/machine-id");
    }
    addComponentIfValid(profile.components, "os_machine_id", machineId);

    // 2. motherboard (DMI product_uuid + board_serial)
    std::string dmiUuid = readSmallFile("/sys/class/dmi/id/product_uuid");
    std::string boardSerial = readSmallFile("/sys/class/dmi/id/board_serial");
    std::string boardName = readSmallFile("/sys/class/dmi/id/board_name");
    std::string mbCombined;
    if (!isOemDummyString(dmiUuid)) mbCombined += dmiUuid;
    if (!isOemDummyString(boardSerial)) {
        if (!mbCombined.empty()) mbCombined += "|";
        mbCombined += boardSerial;
    }
    if (mbCombined.empty() && !isOemDummyString(boardName)) {
        mbCombined = boardName;
    }
    addComponentIfValid(profile.components, "motherboard", mbCombined);

    // 3. cpu_id (/proc/cpuinfo + x86 cpuid)
    std::string cpuDesc;
    {
        std::ifstream cpuf("/proc/cpuinfo");
        std::string line;
        std::string vendorId, family, model, modelName;
        while (std::getline(cpuf, line)) {
            const size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            const std::string key = toLowerTrim(line.substr(0, colon));
            const std::string val = trimLine(line.substr(colon + 1));
            if (key == "vendor_id" && vendorId.empty()) vendorId = val;
            else if (key == "cpu family" && family.empty()) family = val;
            else if (key == "model" && model.empty()) model = val;
            else if (key == "model name" && modelName.empty()) modelName = val;
            else if (key == "flags") {
                if (val.find("hypervisor") != std::string::npos) {
                    profile.isVm = true;
                }
            }
        }
        std::ostringstream oss;
        if (!vendorId.empty()) oss << vendorId;
        if (!family.empty()) oss << ":f" << family;
        if (!model.empty()) oss << ":m" << model;
        if (!modelName.empty()) oss << ":" << modelName;
        cpuDesc = oss.str();
    }
#if defined(__x86_64__) || defined(__i386__)
    {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
            if ((ecx & (1u << 31)) != 0) {
                profile.isVm = true;
            }
            std::ostringstream oss;
            oss << std::hex << eax << ":" << (edx & 0x0FFFFFFFu);
            if (!cpuDesc.empty()) cpuDesc += "|";
            cpuDesc += oss.str();
        }
    }
#endif
    addComponentIfValid(profile.components, "cpu_id", cpuDesc);

    // 4. disk (/dev/disk/by-uuid or /sys/block/*/device/serial)
    std::vector<std::string> diskIds;
    if (DIR* dir = opendir("/dev/disk/by-uuid")) {
        while (struct dirent* ent = readdir(dir)) {
            if (ent->d_name[0] == '.') continue;
            std::string name(ent->d_name);
            if (!isOemDummyString(name)) diskIds.push_back(name);
        }
        closedir(dir);
    }
    if (diskIds.empty()) {
        if (DIR* dir = opendir("/sys/block")) {
            while (struct dirent* ent = readdir(dir)) {
                if (ent->d_name[0] == '.') continue;
                std::string dev(ent->d_name);
                if (dev.rfind("loop", 0) == 0 || dev.rfind("ram", 0) == 0) continue;
                std::string ser = readSmallFile("/sys/block/" + dev + "/device/serial");
                if (!isOemDummyString(ser)) diskIds.push_back(dev + ":" + ser);
            }
            closedir(dir);
        }
    }
    std::sort(diskIds.begin(), diskIds.end());
    diskIds.erase(std::unique(diskIds.begin(), diskIds.end()), diskIds.end());
    if (!diskIds.empty()) {
        std::ostringstream oss;
        for (size_t i = 0; i < diskIds.size(); ++i) {
            if (i > 0) oss << ",";
            oss << diskIds[i];
        }
        addComponentIfValid(profile.components, "disk", oss.str());
    }

    // 5. non-virtual sorted zero-padded MAC addresses
    std::vector<std::string> macs;
    if (DIR* dir = opendir("/sys/class/net")) {
        while (struct dirent* ent = readdir(dir)) {
            if (ent->d_name[0] == '.') continue;
            std::string iface(ent->d_name);
            if (iface == "lo") continue;
            // Filter virtual interfaces (/sys/devices/virtual/)
            char linkBuf[512] = {};
            const std::string sysPath = "/sys/class/net/" + iface;
            ssize_t len = readlink(sysPath.c_str(), linkBuf, sizeof(linkBuf) - 1);
            if (len > 0) {
                linkBuf[len] = '\0';
                if (std::string(linkBuf).find("/virtual/") != std::string::npos) {
                    continue;
                }
            }
            std::string addr = toLowerTrim(readSmallFile(sysPath + "/address"));
            if (addr.size() == 17 && !isOemDummyString(addr)) {
                macs.push_back(addr);
            }
        }
        closedir(dir);
    }
    std::sort(macs.begin(), macs.end());
    macs.erase(std::unique(macs.begin(), macs.end()), macs.end());
    if (!macs.empty()) {
        std::ostringstream oss;
        for (size_t i = 0; i < macs.size(); ++i) {
            if (i > 0) oss << ",";
            oss << macs[i];
        }
        addComponentIfValid(profile.components, "mac", oss.str());
    }

    // VM / container heuristic detection (reported to server; NEVER aborts locally!)
    if (!profile.isVm) {
        if (pathExists("/.dockerenv") || pathExists("/run/.containerenv")) {
            profile.isVm = true;
        }
    }
    if (!profile.isVm) {
        std::string dmiCheck = toLowerTrim(
            readSmallFile("/sys/class/dmi/id/sys_vendor") + " " +
            readSmallFile("/sys/class/dmi/id/product_name") + " " +
            readSmallFile("/sys/class/dmi/id/bios_vendor"));
        static const char* kVmHints[] = {
            "qemu", "kvm", "vmware", "virtualbox", "vbox", "hyper-v",
            "microsoft corporation", "xen", "parallels", "bochs", "google compute engine",
            "amazon ec2", "digitalocean", "oracle cloud"
        };
        for (const char* hint : kVmHints) {
            if (dmiCheck.find(hint) != std::string::npos) {
                profile.isVm = true;
                break;
            }
        }
    }
    if (!profile.isVm) {
        std::string cgroup = toLowerTrim(readWholeFileLimited("/proc/1/cgroup", 4096));
        if (cgroup.find("docker") != std::string::npos ||
            cgroup.find("kubepods") != std::string::npos ||
            cgroup.find("containerd") != std::string::npos ||
            cgroup.find("lxc") != std::string::npos) {
            profile.isVm = true;
        }
    }
#endif

    // Deterministic hashed fallback for minimal container environments so we NEVER emit empty or placeholder HWIDs
    if (profile.components.empty()) {
        std::ostringstream fallback;
        fallback << "host=" << profile.machineName
                 << "|os=" << profile.osInfo
                 << "|cores=" << profile.cores
                 << "|mem=" << profile.memoryBytes
                 << "|disk=" << profile.diskBytes;
#ifndef _WIN32
        struct stat rootSt{};
        if (stat("/", &rootSt) == 0) {
            fallback << "|root=" << static_cast<uint64_t>(rootSt.st_dev)
                     << ":" << static_cast<uint64_t>(rootSt.st_ino);
        }
#endif
        addComponentIfValid(profile.components, "custom", sha256Hex(fallback.str()));
    }

    // Sort components deterministically by type for stable fingerprint derivation
    std::sort(profile.components.begin(), profile.components.end(),
              [](const HwidComponent& a, const HwidComponent& b) {
                  return a.type < b.type;
              });

    std::ostringstream fpInput;
    fpInput << "sls-hwid-v2|platform=" << profile.platform << "\n";
    for (const auto& c : profile.components) {
        fpInput << c.type << ":" << c.value << "\n";
    }
    profile.fingerprint = sha256Hex(fpInput.str());
    return profile;
}

JsonValue hardwareProfileToJson(const HardwareProfile& profile) {
    JsonValue obj = JsonValue::makeObject();
    obj.set("fingerprint", JsonValue::makeString(profile.fingerprint));
    obj.set("cores", JsonValue::makeInt(profile.cores));
    obj.set("memory_bytes", JsonValue::makeInt(profile.memoryBytes));
    obj.set("disk_bytes", JsonValue::makeInt(profile.diskBytes));
    obj.set("platform", JsonValue::makeString(profile.platform));
    obj.set("os_info", JsonValue::makeString(profile.osInfo));
    obj.set("machine_name", JsonValue::makeString(profile.machineName));
    obj.set("is_vm", JsonValue::makeBool(profile.isVm));

    std::vector<JsonValue> compArr;
    compArr.reserve(profile.components.size());
    for (const auto& c : profile.components) {
        JsonValue item = JsonValue::makeObject();
        item.set("type", JsonValue::makeString(c.type));
        item.set("value", JsonValue::makeString(c.value));
        item.set("hash", JsonValue::makeString(c.hash));
        compArr.push_back(std::move(item));
    }
    obj.set("components", JsonValue::makeArray(std::move(compArr)));
    return obj;
}

} // namespace sls
