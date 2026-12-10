#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "json_utils.h"

namespace sls {

struct HwidComponent {
    std::string type;  // "cpu_id" | "motherboard" | "disk" | "os_machine_id" | "mac" | "custom"
    std::string value; // Normalized non-placeholder value
    std::string hash;  // SHA-256 hex of "<type>:<value>"
};

struct HardwareProfile {
    std::string fingerprint; // 64-char lowercase SHA-256 hex (never placeholder)
    std::vector<HwidComponent> components;
    int64_t cores = 1;
    int64_t memoryBytes = 0;
    int64_t diskBytes = 0;
    std::string platform;     // "linux" | "windows" | "darwin" | "unix"
    std::string osInfo;       // e.g. "Linux 6.x x86_64"
    std::string machineName;  // hostname
    bool isVm = false;        // Reported to server; never aborts locally
};

// Collects cross-platform hardware fingerprint & component details.
// Never emits forbidden placeholders even inside minimal containers.
HardwareProfile collectHardwareProfile();

// Serializes HardwareProfile to canonical JSON representation.
JsonValue hardwareProfileToJson(const HardwareProfile& profile);

// Returns true if the given fingerprint or component string is a forbidden placeholder.
bool isForbiddenHardwarePlaceholder(const std::string& value);

} // namespace sls
