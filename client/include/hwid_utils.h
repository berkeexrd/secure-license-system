#pragma once

#include <string>
#include <windows.h>

namespace HWIDUtils {
    // Donanım kimliği hesaplama
    std::string calculate_hwid();
    
    // Machine GUID alma
    std::string get_machine_guid();
    
    // Disk seri numarası alma
    std::string get_disk_serial();
    
    // CPU bilgisi alma
    std::string get_cpu_info();
    
    // MAC adresi alma
    std::string get_mac_address();
    
    // Motherboard seri numarası alma
    std::string get_motherboard_serial();
    
    // Tüm donanım bilgilerini birleştirip hash'le
    std::string combine_hardware_info();
}
