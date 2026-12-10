#!/usr/bin/env node
/**
 * Generates a self-signed TLS certificate (ECDSA P-256 default, optional RSA-2048)
 * with SAN extensions (DNS:localhost, IP:127.0.0.1, IP:::1) using execFileSync('openssl', ...)
 * and prints JSON metadata including the SPKI SHA-256 pin.
 */
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { parseArgs } from 'node:util';

const CN_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const SAN_REGEX = /^[a-zA-Z0-9.,:_-]+$/;

function computeCertMetadata(certPath, keyPath, cn, san, algorithm, created) {
  const pem = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(pem);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  const spkiHash = crypto.createHash('sha256').update(spkiDer);
  const spkiDigest = spkiHash.digest();

  return {
    certPath,
    keyPath,
    cn,
    san: x509.subjectAltName ?? san,
    algorithm,
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    fingerprint256: x509.fingerprint256,
    spkiSha256: spkiDigest.toString('hex'),
    spkiSha256Base64: spkiDigest.toString('base64'),
    created,
  };
}

function main() {
  const { values } = parseArgs({
    options: {
      out: { type: 'string', default: './certificates' },
      cn: { type: 'string', default: 'localhost' },
      days: { type: 'string', default: '365' },
      san: { type: 'string' },
      alg: { type: 'string', default: 'ec' },
      force: { type: 'boolean', default: false },
      json: { type: 'boolean', default: true },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: node scripts/generate-certs.mjs [options]',
        '',
        'Options:',
        '  --out <dir>      Output directory (default: ./certificates)',
        '  --cn <host>      Certificate Common Name (default: localhost)',
        '  --days <n>       Validity period in days, 1..3650 (default: 365)',
        '  --san <list>     Subject Alternative Names (default: DNS:localhost,IP:127.0.0.1,IP:::1)',
        '  --alg <ec|rsa>   Key algorithm: ec (P-256) or rsa (RSA-2048) (default: ec)',
        '  --force          Overwrite existing server.key and server.crt',
        '  --json           Output certificate metadata as JSON (default: true)',
        '  -h, --help       Show this help message',
        '',
      ].join('\n'),
    );
    return;
  }

  const outDir = path.resolve(values.out);
  const cn = values.cn;
  const alg = values.alg;
  const force = Boolean(values.force);

  if (
    !CN_REGEX.test(cn) ||
    cn.includes('..') ||
    cn.startsWith('.') ||
    cn.endsWith('.') ||
    !/[a-zA-Z0-9]/.test(cn)
  ) {
    throw new Error(
      `Invalid --cn value "${cn}". Must be a valid hostname or IP literal without leading/trailing/consecutive dots.`,
    );
  }

  if (!/^\d+$/.test(values.days)) {
    throw new Error(`Invalid --days value "${values.days}". Must be an integer between 1 and 3650.`);
  }
  const days = Number(values.days);
  if (!Number.isSafeInteger(days) || days < 1 || days > 3650) {
    throw new Error(`Invalid --days value "${values.days}". Must be between 1 and 3650.`);
  }

  if (alg !== 'ec' && alg !== 'rsa') {
    throw new Error(`Invalid --alg value "${alg}". Allowed values: "ec", "rsa".`);
  }

  let san = values.san;
  if (!san) {
    const baseSan = 'DNS:localhost,IP:127.0.0.1,IP:::1';
    if (net.isIP(cn) !== 0) {
      san = cn === '127.0.0.1' || cn === '::1' ? baseSan : `IP:${cn},${baseSan}`;
    } else {
      san = cn !== 'localhost' ? `DNS:${cn},${baseSan}` : baseSan;
    }
  }
  if (!SAN_REGEX.test(san)) {
    throw new Error(`Invalid --san value "${san}".`);
  }

  fs.mkdirSync(outDir, { recursive: true, mode: 0o750 });
  const keyPath = path.join(outDir, 'server.key');
  const certPath = path.join(outDir, 'server.crt');

  if (!force && fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    fs.chmodSync(keyPath, 0o600);
    fs.chmodSync(certPath, 0o644);
    const meta = computeCertMetadata(certPath, keyPath, cn, san, alg, false);
    process.stdout.write(`${JSON.stringify(meta)}\n`);
    return;
  }

  const keyArgs =
    alg === 'ec'
      ? ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']
      : ['-newkey', 'rsa:2048'];
  const keyUsage =
    alg === 'ec'
      ? 'critical,digitalSignature'
      : 'critical,digitalSignature,keyEncipherment';

  const opensslArgs = [
    'req',
    '-x509',
    ...keyArgs,
    '-nodes',
    '-days',
    String(days),
    '-subj',
    `/CN=${cn}`,
    '-addext',
    `subjectAltName=${san}`,
    '-addext',
    'basicConstraints=critical,CA:FALSE',
    '-addext',
    `keyUsage=${keyUsage}`,
    '-addext',
    'extendedKeyUsage=serverAuth',
    '-keyout',
    keyPath,
    '-out',
    certPath,
  ];

  execFileSync('openssl', opensslArgs, {
    stdio: ['ignore', 'ignore', 'pipe'],
  });

  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o644);

  const meta = computeCertMetadata(certPath, keyPath, cn, san, alg, true);
  process.stdout.write(`${JSON.stringify(meta)}\n`);
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[generate-certs] ERROR: ${message}\n`);
  process.exit(1);
}
