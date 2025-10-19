#!/bin/bash

echo "========================================"
echo "Starting All Services"
echo "========================================"

# Log dizinini oluştur
mkdir -p logs

# Socket server'ı başlat (arka planda)
echo "Socket server başlatılıyor..."
cd server
npm start &
SERVER_PID=$!
cd ..

# 5 saniye bekle
sleep 5

# Admin panel'i başlat (arka planda)
echo "Admin panel başlatılıyor..."
cd admin-panel
npm start &
ADMIN_PID=$!
cd ..

echo "========================================"
echo "Tüm servisler başlatıldı!"
echo ""
echo "Socket Server: https://localhost:8443"
echo "Admin Panel: http://localhost:3000"
echo ""
echo "Çıkmak için Ctrl+C tuşlayın"
echo "========================================"

# Graceful shutdown
trap 'echo "Servisler durduruluyor..."; kill $SERVER_PID $ADMIN_PID; exit' INT

# Servislerin çalışmasını bekle
wait
