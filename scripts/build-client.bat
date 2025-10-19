@echo off
echo ========================================
echo C++ Client Build Script
echo ========================================

REM Build dizinini oluştur
if not exist "client\build" mkdir "client\build"
cd "client\build"

REM CMake yapılandırması
echo CMake yapılandırması yapılıyor...
cmake .. -G "Visual Studio 16 2019" -A x64
if %errorlevel% neq 0 (
    echo HATA: CMake yapılandırması başarısız!
    pause
    exit /b 1
)

REM Projeyi derle
echo Proje derleniyor...
cmake --build . --config Release
if %errorlevel% neq 0 (
    echo HATA: Derleme başarısız!
    pause
    exit /b 1
)

echo ========================================
echo Derleme başarılı!
echo Çıktı: client\build\Release\LicenseClient.exe
echo ========================================

pause
