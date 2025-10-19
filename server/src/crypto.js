const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const config = require('./config');

class CryptoUtils {
  constructor() {
    this.tokenSecret = config.security.tokenSecret;
    this.encryptionKey = config.security.encryptionKey;
    this.hmacKey = config.security.hmacKey;
    this.bcryptRounds = config.security.bcryptRounds;
  }

  // Hash functions
  sha256(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
  }

  sha512(input) {
    return crypto.createHash('sha512').update(input).digest('hex');
  }

  // HMAC functions
  hmacSha256(data, key = this.hmacKey) {
    return crypto.createHmac('sha256', key).update(data).digest('hex');
  }

  hmacSha512(data, key = this.hmacKey) {
    return crypto.createHmac('sha512', key).update(data).digest('hex');
  }

  // Password hashing
  async hashPassword(password) {
    return await bcrypt.hash(password, this.bcryptRounds);
  }

  async verifyPassword(password, hash) {
    return await bcrypt.compare(password, hash);
  }

  // JWT functions
  generateToken(payload, expiresIn = '5m') {
    return jwt.sign(payload, this.tokenSecret, { 
      expiresIn,
      issuer: 'license-server',
      audience: 'license-client'
    });
  }

  verifyToken(token) {
    try {
      return jwt.verify(token, this.tokenSecret, {
        issuer: 'license-server',
        audience: 'license-client'
      });
    } catch (error) {
      throw new Error('Geçersiz token');
    }
  }

  // Session token generation
  generateSessionToken(userId, clientIp) {
    const payload = {
      userId,
      clientIp,
      issuedAt: Date.now(),
      nonce: this.generateNonce()
    };
    
    const token = this.generateToken(payload, '5m');
    const signature = this.hmacSha256(token);
    
    return `${token}.${signature}`;
  }

  verifySessionToken(token) {
    try {
      const [jwtToken, signature] = token.split('.');
      
      if (!jwtToken || !signature) {
        throw new Error('Geçersiz token formatı');
      }

      // Verify HMAC signature
      const expectedSignature = this.hmacSha256(jwtToken);
      if (signature !== expectedSignature) {
        throw new Error('Token imzası geçersiz');
      }

      // Verify JWT
      const payload = this.verifyToken(jwtToken);
      return payload;
    } catch (error) {
      throw new Error('Geçersiz session token');
    }
  }

  // Encryption/Decryption
  encryptAES256(data, key = this.encryptionKey) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipher('aes-256-cbc', key);
    let encrypted = cipher.update(data, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return iv.toString('hex') + ':' + encrypted;
  }

  decryptAES256(encryptedData, key = this.encryptionKey) {
    const parts = encryptedData.split(':');
    if (parts.length !== 2) {
      throw new Error('Geçersiz şifrelenmiş veri formatı');
    }
    
    const iv = Buffer.from(parts[0], 'hex');
    const encrypted = parts[1];
    const decipher = crypto.createDecipher('aes-256-cbc', key);
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  // AES-GCM encryption (more secure)
  encryptAESGCM(data, key = this.encryptionKey) {
    const iv = crypto.randomBytes(12); // 96-bit IV for GCM
    const cipher = crypto.createCipher('aes-256-gcm', key);
    cipher.setAAD(Buffer.from('license-system', 'utf8'));
    
    let encrypted = cipher.update(data, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    
    const authTag = cipher.getAuthTag();
    return iv.toString('hex') + ':' + authTag.toString('hex') + ':' + encrypted;
  }

  decryptAESGCM(encryptedData, key = this.encryptionKey) {
    const parts = encryptedData.split(':');
    if (parts.length !== 3) {
      throw new Error('Geçersiz şifrelenmiş veri formatı');
    }
    
    const iv = Buffer.from(parts[0], 'hex');
    const authTag = Buffer.from(parts[1], 'hex');
    const encrypted = parts[2];
    
    const decipher = crypto.createDecipher('aes-256-gcm', key);
    decipher.setAAD(Buffer.from('license-system', 'utf8'));
    decipher.setAuthTag(authTag);
    
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  // File encryption
  encryptFile(fileBuffer, key = this.encryptionKey) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipher('aes-256-cbc', key);
    
    const encrypted = Buffer.concat([
      cipher.update(fileBuffer),
      cipher.final()
    ]);
    
    return Buffer.concat([iv, encrypted]);
  }

  decryptFile(encryptedBuffer, key = this.encryptionKey) {
    const iv = encryptedBuffer.slice(0, 16);
    const encrypted = encryptedBuffer.slice(16);
    
    const decipher = crypto.createDecipher('aes-256-cbc', key);
    
    return Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);
  }

  // Random functions
  generateNonce(length = 32) {
    return crypto.randomBytes(length).toString('hex');
  }

  generateRandomString(length = 16) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
      result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
  }

  generateRandomBytes(length) {
    return crypto.randomBytes(length);
  }

  // Base64 functions
  base64Encode(data) {
    if (Buffer.isBuffer(data)) {
      return data.toString('base64');
    }
    return Buffer.from(data, 'utf8').toString('base64');
  }

  base64Decode(encodedData) {
    return Buffer.from(encodedData, 'base64');
  }

  // Checksum functions
  calculateChecksum(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
  }

  calculateFileChecksum(filePath) {
    return new Promise((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = require('fs').createReadStream(filePath);
      
      stream.on('data', data => hash.update(data));
      stream.on('end', () => resolve(hash.digest('hex')));
      stream.on('error', reject);
    });
  }

  // PBKDF2 key derivation
  deriveKey(password, salt, iterations = 100000, keyLength = 32) {
    return crypto.pbkdf2Sync(password, salt, iterations, keyLength, 'sha512');
  }

  // Timing attack safe comparison
  timingSafeEqual(a, b) {
    if (a.length !== b.length) {
      return false;
    }
    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
  }

  // Secure random number generation
  secureRandom(min = 0, max = 1) {
    const range = max - min;
    const bytesNeeded = Math.ceil(Math.log2(range) / 8);
    const maxValidValue = Math.floor(256 ** bytesNeeded / range) * range - 1;
    
    let randomValue;
    do {
      randomValue = 0;
      const randomBytes = crypto.randomBytes(bytesNeeded);
      for (let i = 0; i < bytesNeeded; i++) {
        randomValue = (randomValue << 8) + randomBytes[i];
      }
    } while (randomValue > maxValidValue);
    
    return min + (randomValue % range);
  }
}

module.exports = new CryptoUtils();
