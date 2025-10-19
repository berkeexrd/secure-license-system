@echo off
echo ========================================
echo Starting All Services (Windows)
echo ========================================

REM Log dizinini oluştur
if not exist "logs" mkdir "logs"

REM Socket server'ı başlat (yeni pencerede)
echo Socket server başlatılıyor...
start "Socket Server" cmd /k "cd server && npm start"

REM 5 saniye bekle
timeout /t 5 /nobreak > nul

REM Admin panel'i başlat (yeni pencerede)
echo Admin panel başlatılıyor...
start "Admin Panel" cmd /k "cd admin-panel && npm start"

echo ========================================
echo Tüm servisler başlatıldı!
echo.
echo Socket Server: https://localhost:8443
echo Admin Panel: http://localhost:3000
echo.
echo Servisleri durdurmak için pencereleri kapatın
echo ========================================

pause
