#include "../include/hwid_utils.h"
#include "../include/crypto_utils.h"
#include <windows.h>
#include <winreg.h>
#include <iphlpapi.h>
#include <intrin.h>
#include <string>
#include <sstream>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")

namespace HWIDUtils {

std::string calculate_hwid() {
    std::string machine_guid = get_machine_guid();
    std::string disk_serial = get_disk_serial();
    std::string cpu_info = get_cpu_info();
    std::string mac_address = get_mac_address();
    std::string motherboard_serial = get_motherboard_serial();
    
    std::string combined = machine_guid + disk_serial + cpu_info + mac_address + motherboard_serial;
    return CryptoUtils::sha256(combined);
}

std::string get_machine_guid() {
    HKEY hKey;
    char buffer[256];
    DWORD bufferSize = sizeof(buffer);
    
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, 
                      "SOFTWARE\\Microsoft\\Cryptography", 
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        
        if (RegQueryValueExA(hKey, "MachineGuid", NULL, NULL, 
                            (LPBYTE)buffer, &bufferSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return std::string(buffer);
        }
        RegCloseKey(hKey);
    }
    
    return "unknown_machine_guid";
}

std::string get_disk_serial() {
    char volumeName[MAX_PATH];
    char fileSystemName[MAX_PATH];
    DWORD serialNumber = 0;
    DWORD maxComponentLength = 0;
    DWORD fileSystemFlags = 0;
    
    if (GetVolumeInformationA("C:\\", volumeName, sizeof(volumeName), 
                             &serialNumber, &maxComponentLength, 
                             &fileSystemFlags, fileSystemName, 
                             sizeof(fileSystemName))) {
        std::stringstream ss;
        ss << std::hex << serialNumber;
        return ss.str();
    }
    
    return "unknown_disk_serial";
}

std::string get_cpu_info() {
    int cpuInfo[4];
    char cpuString[0x40];
    
    __cpuid(cpuInfo, 0);
    memset(cpuString, 0, sizeof(cpuString));
    
    *((int*)cpuString) = cpuInfo[1];
    *((int*)(cpuString + 4)) = cpuInfo[3];
    *((int*)(cpuString + 8)) = cpuInfo[2];
    
    return std::string(cpuString);
}

std::string get_mac_address() {
    IP_ADAPTER_INFO adapterInfo[16];
    DWORD dwBufLen = sizeof(adapterInfo);
    
    DWORD dwStatus = GetAdaptersInfo(adapterInfo, &dwBufLen);
    if (dwStatus == ERROR_SUCCESS) {
        PIP_ADAPTER_INFO pAdapterInfo = adapterInfo;
        do {
            if (pAdapterInfo->Type == MIB_IF_TYPE_ETHERNET || 
                pAdapterInfo->Type == IF_TYPE_IEEE80211) {
                
                std::stringstream ss;
                for (UINT i = 0; i < pAdapterInfo->AddressLength; i++) {
                    if (i > 0) ss << ":";
                    ss << std::hex << std::uppercase << (int)pAdapterInfo->Address[i];
                }
                return ss.str();
            }
            pAdapterInfo = pAdapterInfo->Next;
        } while (pAdapterInfo);
    }
    
    return "unknown_mac_address";
}

std::string get_motherboard_serial() {
    HKEY hKey;
    char buffer[256];
    DWORD bufferSize = sizeof(buffer);
    
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, 
                      "HARDWARE\\DESCRIPTION\\System\\BIOS", 
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        
        if (RegQueryValueExA(hKey, "BaseBoardSerialNumber", NULL, NULL, 
                            (LPBYTE)buffer, &bufferSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return std::string(buffer);
        }
        RegCloseKey(hKey);
    }
    
    return "unknown_motherboard_serial";
}

std::string combine_hardware_info() {
    return calculate_hwid();
}

} // namespace HWIDUtils
