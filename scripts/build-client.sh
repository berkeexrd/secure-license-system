#!/bin/bash

echo "========================================"
echo "C++ Client Build Script (Linux/macOS)"
echo "========================================"

# Build dizinini oluştur
mkdir -p client/build
cd client/build

# CMake yapılandırması
echo "CMake yapılandırması yapılıyor..."
cmake .. -DCMAKE_BUILD_TYPE=Release
if [ $? -ne 0 ]; then
    echo "HATA: CMake yapılandırması başarısız!"
    exit 1
fi

# Projeyi derle
echo "Proje derleniyor..."
make -j$(nproc)
if [ $? -ne 0 ]; then
    echo "HATA: Derleme başarısız!"
    exit 1
fi

echo "========================================"
echo "Derleme başarılı!"
echo "Çıktı: client/build/LicenseClient"
echo "========================================"
