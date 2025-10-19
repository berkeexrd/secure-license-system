const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('./config');
const database = require('./database');
const cryptoUtils = require('./crypto');
const logger = require('./logger');

class SocketServer {
  constructor() {
    this.server = null;
    this.clients = new Map();
    this.cleanupInterval = null;
    this.isRunning = false;
  }

  async start() {
    try {
      // Veritabanına bağlan
      await database.connect();
      
      // TLS sertifikalarını yükle
      const tlsOptions = await this.loadTLSCertificates();
      
      // TLS sunucusunu oluştur
      this.server = tls.createServer(tlsOptions, (socket) => {
        this.handleClient(socket);
      });

      // Hata yönetimi
      this.server.on('error', (error) => {
        logger.logError(error, { context: 'TLS Server' });
      });

      // Sunucuyu başlat
      this.server.listen(config.server.port, config.server.host, () => {
        this.isRunning = true;
        logger.logInfo(`TLS Socket sunucusu başlatıldı: ${config.server.host}:${config.server.port}`);
        
        // Temizlik işlemlerini başlat
        this.startCleanupTasks();
      });

    } catch (error) {
      logger.logError(error, { context: 'Socket Server Start' });
      throw error;
    }
  }

  async stop() {
    try {
      this.isRunning = false;
      
      // Temizlik işlemlerini durdur
      if (this.cleanupInterval) {
        clearInterval(this.cleanupInterval);
      }

      // Tüm istemci bağlantılarını kapat
      for (const [clientId, client] of this.clients) {
        try {
          client.socket.end();
        } catch (error) {
          logger.logWarning(`İstemci kapatma hatası: ${clientId}`, { error: error.message });
        }
      }
      this.clients.clear();

      // Sunucuyu kapat
      if (this.server) {
        this.server.close();
      }

      // Veritabanı bağlantısını kapat
      await database.disconnect();

      logger.logInfo('Socket sunucusu durduruldu');
    } catch (error) {
      logger.logError(error, { context: 'Socket Server Stop' });
    }
  }

  async loadTLSCertificates() {
    try {
      const keyPath = config.server.tls.key;
      const certPath = config.server.tls.cert;
      const caPath = config.server.tls.ca;

      // Sertifika dosyalarının varlığını kontrol et
      if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
        throw new Error('TLS sertifika dosyaları bulunamadı');
      }

      const tlsOptions = {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
        rejectUnauthorized: false, // Self-signed sertifikalar için
        requestCert: false,
        ciphers: [
          'ECDHE-RSA-AES256-GCM-SHA384',
          'ECDHE-RSA-AES128-GCM-SHA256',
          'ECDHE-RSA-AES256-SHA384',
          'ECDHE-RSA-AES128-SHA256'
        ].join(':'),
        honorCipherOrder: true,
        secureProtocol: 'TLSv1_2_method'
      };

      // CA sertifikası varsa ekle
      if (fs.existsSync(caPath)) {
        tlsOptions.ca = fs.readFileSync(caPath);
        tlsOptions.rejectUnauthorized = true;
      }

      return tlsOptions;
    } catch (error) {
      logger.logError(error, { context: 'TLS Certificate Loading' });
      throw error;
    }
  }

  handleClient(socket) {
    const clientId = this.generateClientId();
    const clientInfo = {
      id: clientId,
      socket: socket,
      ip: socket.remoteAddress,
      port: socket.remotePort,
      connectedAt: new Date(),
      lastActivity: new Date(),
      authenticated: false,
      userId: null,
      sessionToken: null,
      userAgent: null
    };

    this.clients.set(clientId, clientInfo);

    logger.logInfo(`Yeni istemci bağlandı: ${clientId}`, {
      ip: clientInfo.ip,
      port: clientInfo.port
    });

    // Socket olayları
    socket.on('data', (data) => {
      this.handleClientData(clientId, data);
    });

    socket.on('close', () => {
      this.handleClientDisconnect(clientId);
    });

    socket.on('error', (error) => {
      logger.logWarning(`İstemci hatası: ${clientId}`, { error: error.message });
      this.handleClientDisconnect(clientId);
    });

    // Timeout ayarla
    socket.setTimeout(config.security.sessionTimeout * 1000);
    socket.on('timeout', () => {
      logger.logInfo(`İstemci timeout: ${clientId}`);
      this.handleClientDisconnect(clientId);
    });
  }

  async handleClientData(clientId, data) {
    try {
      const client = this.clients.get(clientId);
      if (!client) return;

      client.lastActivity = new Date();

      // JSON mesajını parse et
      const message = JSON.parse(data.toString());
      
      logger.logDebug(`İstemci mesajı alındı: ${clientId}`, {
        type: message.type,
        timestamp: message.timestamp
      });

      // Mesaj tipine göre işle
      switch (message.type) {
        case 'AUTH_REQUEST':
          await this.handleAuthRequest(clientId, message);
          break;
        case 'DOWNLOAD_REQUEST':
          await this.handleDownloadRequest(clientId, message);
          break;
        case 'HEARTBEAT':
          await this.handleHeartbeat(clientId, message);
          break;
        case 'LOGOUT':
          await this.handleLogout(clientId, message);
          break;
        default:
          await this.sendError(clientId, 'GEN_001', 'Bilinmeyen mesaj tipi');
      }

    } catch (error) {
      logger.logError(error, { context: 'Client Data Handling', clientId });
      await this.sendError(clientId, 'GEN_002', 'Mesaj işleme hatası');
    }
  }

  async handleAuthRequest(clientId, message) {
    try {
      const client = this.clients.get(clientId);
      if (!client) return;

      const { username, password_hash, hwid, client_version, nonce } = message.payload;

      // Nonce doğrulama
      const nonceValid = await database.validateNonce(nonce);
      if (!nonceValid) {
        await this.sendAuthResponse(clientId, false, null, [], 'Geçersiz nonce');
        return;
      }

      // Kullanıcıyı bul
      const user = await database.getUserByUsername(username);
      if (!user) {
        await this.logSecurityEvent('login_failed', null, client.ip, client.userAgent, {
          reason: 'user_not_found',
          username
        }, 'medium');
        await this.sendAuthResponse(clientId, false, null, [], 'Geçersiz kimlik bilgileri');
        return;
      }

      // Hesap kilidi kontrolü
      if (user.locked_until && new Date() < new Date(user.locked_until)) {
        await this.logSecurityEvent('login_failed', user.id, client.ip, client.userAgent, {
          reason: 'account_locked',
          locked_until: user.locked_until
        }, 'high');
        await this.sendAuthResponse(clientId, false, null, [], 'Hesap kilitli');
        return;
      }

      // Parola doğrulama
      const passwordValid = await cryptoUtils.verifyPassword(password_hash, user.password_hash);
      if (!passwordValid) {
        // Başarısız giriş sayısını artır
        const newAttempts = user.login_attempts + 1;
        const lockUntil = newAttempts >= config.security.maxLoginAttempts 
          ? new Date(Date.now() + config.security.lockoutDuration * 1000)
          : null;

        await database.updateUserLoginAttempts(user.id, newAttempts, lockUntil);

        await this.logSecurityEvent('login_failed', user.id, client.ip, client.userAgent, {
          reason: 'invalid_password',
          attempts: newAttempts
        }, 'medium');

        await this.sendAuthResponse(clientId, false, null, [], 'Geçersiz kimlik bilgileri');
        return;
      }

      // HWID kontrolü
      if (user.hwid_hash !== hwid) {
        await this.logSecurityEvent('hwid_mismatch', user.id, client.ip, client.userAgent, {
          expected_hwid: user.hwid_hash,
          received_hwid: hwid
        }, 'high');
        await this.sendAuthResponse(clientId, false, null, [], 'HWID eşleşmiyor');
        return;
      }

      // Lisans süresi kontrolü
      if (new Date() > new Date(user.license_expiry)) {
        await this.logSecurityEvent('license_expired', user.id, client.ip, client.userAgent, {
          license_expiry: user.license_expiry
        }, 'medium');
        await this.sendAuthResponse(clientId, false, null, [], 'Lisans süresi dolmuş');
        return;
      }

      // Başarılı giriş
      await database.resetUserLoginAttempts(user.id);
      
      // Session token oluştur
      const sessionToken = cryptoUtils.generateSessionToken(user.id, client.ip);
      const expiresAt = new Date(Date.now() + config.security.sessionTimeout * 1000);

      // Session'ı veritabanına kaydet
      await database.createSession({
        session_token: sessionToken,
        user_id: user.id,
        client_ip: client.ip,
        user_agent: client.userAgent,
        expires_at: expiresAt
      });

      // Kullanıcının erişebileceği dosyaları al
      const allowedFiles = await database.getFilesByUserRole(user.role);
      const fileIds = allowedFiles.map(file => file.fileid);

      // İstemci bilgilerini güncelle
      client.authenticated = true;
      client.userId = user.id;
      client.sessionToken = sessionToken;

      await this.logSecurityEvent('login_success', user.id, client.ip, client.userAgent, {
        client_version,
        session_token: sessionToken.substring(0, 20) + '...'
      }, 'low');

      await this.sendAuthResponse(clientId, true, sessionToken, fileIds, null);

    } catch (error) {
      logger.logError(error, { context: 'Auth Request Handling', clientId });
      await this.sendAuthResponse(clientId, false, null, [], 'Sunucu hatası');
    }
  }

  async handleDownloadRequest(clientId, message) {
    try {
      const client = this.clients.get(clientId);
      if (!client || !client.authenticated) {
        await this.sendError(clientId, 'AUTH_001', 'Kimlik doğrulama gerekli');
        return;
      }

      const { session_token, fileid, chunk_size = 8192 } = message.payload;

      // Session token doğrulama
      if (session_token !== client.sessionToken) {
        await this.sendError(clientId, 'AUTH_002', 'Geçersiz session token');
        return;
      }

      // Dosyayı bul
      const file = await database.getFileById(fileid);
      if (!file) {
        await this.sendError(clientId, 'FILE_001', 'Dosya bulunamadı');
        return;
      }

      // İndirme yetkisi kontrolü
      const allowedRoles = JSON.parse(file.allowed_roles);
      const user = await database.getUserById(client.userId);
      if (!allowedRoles.includes(user.role)) {
        await this.sendError(clientId, 'FILE_002', 'Dosya indirme yetkisi yok');
        return;
      }

      // İndirme logu oluştur
      const downloadLogId = await database.createDownloadLog({
        user_id: client.userId,
        file_id: file.id,
        session_token: session_token,
        file_size: file.file_size,
        client_ip: client.ip,
        status: 'started'
      });

      // Dosyayı şifreli olarak gönder
      await this.sendFile(clientId, file, chunk_size, downloadLogId);

    } catch (error) {
      logger.logError(error, { context: 'Download Request Handling', clientId });
      await this.sendError(clientId, 'FILE_003', 'Dosya indirme hatası');
    }
  }

  async handleHeartbeat(clientId, message) {
    try {
      const client = this.clients.get(clientId);
      if (!client) return;

      const { session_token } = message.payload;

      if (client.authenticated && session_token === client.sessionToken) {
        // Session aktivitesini güncelle
        await database.updateSessionActivity(session_token);
        client.lastActivity = new Date();

        await this.sendHeartbeatResponse(clientId, true);
      } else {
        await this.sendHeartbeatResponse(clientId, false);
      }

    } catch (error) {
      logger.logError(error, { context: 'Heartbeat Handling', clientId });
      await this.sendHeartbeatResponse(clientId, false);
    }
  }

  async handleLogout(clientId, message) {
    try {
      const client = this.clients.get(clientId);
      if (!client) return;

      const { session_token } = message.payload;

      if (client.authenticated && session_token === client.sessionToken) {
        // Session'ı geçersiz kıl
        await database.invalidateSession(session_token);
        
        await this.logSecurityEvent('logout', client.userId, client.ip, client.userAgent, {
          session_token: session_token.substring(0, 20) + '...'
        }, 'low');
      }

      // İstemciyi kapat
      client.socket.end();

    } catch (error) {
      logger.logError(error, { context: 'Logout Handling', clientId });
    }
  }

  async sendFile(clientId, file, chunkSize, downloadLogId) {
    try {
      const client = this.clients.get(clientId);
      if (!client) return;

      const filePath = path.join(config.files.uploadPath, file.file_path);
      
      if (!fs.existsSync(filePath)) {
        await this.sendError(clientId, 'FILE_004', 'Dosya dosya sisteminde bulunamadı');
        return;
      }

      const fileBuffer = fs.readFileSync(filePath);
      const totalChunks = Math.ceil(fileBuffer.length / chunkSize);

      // Dosyayı şifrele
      const encryptedBuffer = cryptoUtils.encryptFile(fileBuffer);
      const encryptedChunks = Math.ceil(encryptedBuffer.length / chunkSize);

      for (let i = 0; i < encryptedChunks; i++) {
        const start = i * chunkSize;
        const end = Math.min(start + chunkSize, encryptedBuffer.length);
        const chunk = encryptedBuffer.slice(start, end);
        const chunkData = cryptoUtils.base64Encode(chunk);
        const chunkChecksum = cryptoUtils.calculateChecksum(chunk);

        const chunkMessage = {
          type: 'DOWNLOAD_CHUNK',
          payload: {
            fileid: file.fileid,
            chunk_index: i,
            total_chunks: encryptedChunks,
            data: chunkData,
            checksum: chunkChecksum
          },
          timestamp: Date.now(),
          nonce: cryptoUtils.generateNonce()
        };

        await this.sendMessage(clientId, chunkMessage);
      }

      // İndirme tamamlandı mesajı
      const completeMessage = {
        type: 'DOWNLOAD_COMPLETE',
        payload: {
          fileid: file.fileid,
          file_checksum: file.file_hash,
          file_size: file.file_size
        },
        timestamp: Date.now(),
        nonce: cryptoUtils.generateNonce()
      };

      await this.sendMessage(clientId, completeMessage);

      // İndirme logunu güncelle
      await database.updateDownloadLog(downloadLogId, {
        status: 'completed',
        download_completed_at: new Date(),
        bytes_downloaded: file.file_size
      });

      // Dosya indirme sayısını artır
      await database.updateFileDownloadCount(file.fileid);

    } catch (error) {
      logger.logError(error, { context: 'File Sending', clientId });
      await this.sendError(clientId, 'FILE_005', 'Dosya gönderme hatası');
    }
  }

  async sendAuthResponse(clientId, success, sessionToken, allowedFiles, errorReason) {
    const message = {
      type: 'AUTH_RESPONSE',
      payload: success ? {
        status: 'ok',
        session_token: sessionToken,
        allowed_fileids: allowedFiles,
        server_time: Date.now(),
        expires_at: Date.now() + config.security.sessionTimeout * 1000
      } : {
        status: 'error',
        reason: errorReason || 'Bilinmeyen hata'
      },
      timestamp: Date.now(),
      nonce: cryptoUtils.generateNonce()
    };

    await this.sendMessage(clientId, message);
  }

  async sendHeartbeatResponse(clientId, success) {
    const message = {
      type: 'HEARTBEAT_RESPONSE',
      payload: {
        status: success ? 'ok' : 'error',
        server_time: Date.now()
      },
      timestamp: Date.now(),
      nonce: cryptoUtils.generateNonce()
    };

    await this.sendMessage(clientId, message);
  }

  async sendError(clientId, errorCode, message) {
    const errorMessage = {
      type: 'ERROR',
      payload: {
        error_code: errorCode,
        message: message,
        details: 'Detaylı hata bilgisi için logları kontrol edin'
      },
      timestamp: Date.now(),
      nonce: cryptoUtils.generateNonce()
    };

    await this.sendMessage(clientId, errorMessage);
  }

  async sendMessage(clientId, message) {
    try {
      const client = this.clients.get(clientId);
      if (!client || !client.socket) return;

      const jsonMessage = JSON.stringify(message);
      client.socket.write(jsonMessage + '\n');

      logger.logDebug(`Mesaj gönderildi: ${clientId}`, {
        type: message.type,
        size: jsonMessage.length
      });

    } catch (error) {
      logger.logError(error, { context: 'Message Sending', clientId });
    }
  }

  handleClientDisconnect(clientId) {
    const client = this.clients.get(clientId);
    if (client) {
      logger.logInfo(`İstemci bağlantısı kesildi: ${clientId}`, {
        ip: client.ip,
        duration: Date.now() - client.connectedAt.getTime()
      });

      // Session'ı geçersiz kıl
      if (client.authenticated && client.sessionToken) {
        database.invalidateSession(client.sessionToken).catch(error => {
          logger.logWarning(`Session geçersiz kılma hatası: ${clientId}`, { error: error.message });
        });
      }

      this.clients.delete(clientId);
    }
  }

  generateClientId() {
    return cryptoUtils.generateNonce(16);
  }

  startCleanupTasks() {
    // Her 5 dakikada bir temizlik yap
    this.cleanupInterval = setInterval(async () => {
      try {
        // Eski session'ları temizle
        const cleanedSessions = await database.cleanupExpiredSessions();
        if (cleanedSessions > 0) {
          logger.logInfo(`Temizlenen eski session sayısı: ${cleanedSessions}`);
        }

        // Eski nonce'ları temizle
        const cleanedNonces = await database.cleanupExpiredNonces();
        if (cleanedNonces > 0) {
          logger.logInfo(`Temizlenen eski nonce sayısı: ${cleanedNonces}`);
        }

        // Timeout olan istemcileri kapat
        const now = Date.now();
        for (const [clientId, client] of this.clients) {
          const timeSinceActivity = now - client.lastActivity.getTime();
          if (timeSinceActivity > config.security.sessionTimeout * 1000) {
            logger.logInfo(`Timeout istemci kapatılıyor: ${clientId}`);
            client.socket.end();
          }
        }

      } catch (error) {
        logger.logError(error, { context: 'Cleanup Tasks' });
      }
    }, 5 * 60 * 1000); // 5 dakika
  }

  async logSecurityEvent(eventType, userId, clientIp, userAgent, eventData, severity) {
    try {
      await database.logSecurityEvent({
        event_type: eventType,
        user_id: userId,
        client_ip: clientIp,
        user_agent: userAgent,
        event_data: eventData,
        severity: severity
      });
    } catch (error) {
      logger.logError(error, { context: 'Security Event Logging' });
    }
  }

  getClientCount() {
    return this.clients.size;
  }

  getActiveClients() {
    return Array.from(this.clients.values()).map(client => ({
      id: client.id,
      ip: client.ip,
      connectedAt: client.connectedAt,
      lastActivity: client.lastActivity,
      authenticated: client.authenticated,
      userId: client.userId
    }));
  }
}

module.exports = SocketServer;
