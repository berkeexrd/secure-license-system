import { MAX_INCOMING_FRAME_BYTES, MAX_OUTGOING_FRAME_BYTES } from './protocol.js';

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export class FrameDecodeError extends Error {
  readonly code: 'FRAME_EMPTY' | 'FRAME_TOO_LARGE' | 'FRAME_INVALID_JSON';

  constructor(
    code: 'FRAME_EMPTY' | 'FRAME_TOO_LARGE' | 'FRAME_INVALID_JSON',
    message: string,
  ) {
    super(message);
    this.name = 'FrameDecodeError';
    this.code = code;
  }
}

/**
 * Encodes a JSON-serializable frame with a 4-byte unsigned big-endian length prefix.
 * Enforces `MAX_OUTGOING_FRAME_BYTES` (512 KiB).
 */
export function encodeFrame(obj: unknown, maxBytes = MAX_OUTGOING_FRAME_BYTES): Buffer {
  const jsonBuf = Buffer.from(JSON.stringify(obj), 'utf8');
  if (jsonBuf.byteLength === 0) {
    throw new FrameDecodeError('FRAME_EMPTY', 'Cannot encode empty frame');
  }
  if (jsonBuf.byteLength > maxBytes) {
    throw new FrameDecodeError(
      'FRAME_TOO_LARGE',
      `Outgoing frame (${jsonBuf.byteLength}B) exceeds limit (${maxBytes}B)`,
    );
  }
  const out = Buffer.allocUnsafe(4 + jsonBuf.byteLength);
  out.writeUInt32BE(jsonBuf.byteLength, 0);
  jsonBuf.copy(out, 4);
  return out;
}

/**
 * Incremental `uint32be` length-prefixed JSON frame decoder.
 * - Handles arbitrary TCP/TLS fragmentation (including 1-byte reads) and coalesced frames.
 * - Rejects `len === 0` or `len > maxBytes` IMMEDIATELY upon reading the 4-byte header
 *   before waiting for or buffering body bytes!
 */
export class FrameDecoder {
  private readonly maxBytes: number;
  private readonly chunks: Buffer[] = [];
  private bufferedBytes = 0;
  private expectedBodyLen: number | null = null;

  constructor(maxBytes = MAX_INCOMING_FRAME_BYTES) {
    this.maxBytes = maxBytes;
  }

  private consumeBytes(count: number): Buffer {
    if (count === 0) return Buffer.alloc(0);
    if (this.chunks.length === 1 && this.chunks[0].byteLength === count) {
      const only = this.chunks.pop()!;
      this.bufferedBytes = 0;
      return only;
    }

    const out = Buffer.allocUnsafe(count);
    let offset = 0;
    while (offset < count && this.chunks.length > 0) {
      const head = this.chunks[0];
      const need = count - offset;
      if (head.byteLength <= need) {
        head.copy(out, offset);
        offset += head.byteLength;
        this.chunks.shift();
      } else {
        head.copy(out, offset, 0, need);
        this.chunks[0] = head.subarray(need);
        offset += need;
      }
    }
    this.bufferedBytes -= count;
    return out;
  }

  push(chunk: Buffer): unknown[] {
    if (chunk.byteLength === 0) return [];
    this.chunks.push(chunk);
    this.bufferedBytes += chunk.byteLength;

    const frames: unknown[] = [];

    while (true) {
      if (this.expectedBodyLen === null) {
        if (this.bufferedBytes < 4) break;
        const header = this.consumeBytes(4);
        const bodyLen = header.readUInt32BE(0);
        if (bodyLen === 0) {
          this.reset();
          throw new FrameDecodeError('FRAME_EMPTY', 'Zero-length frame is not allowed');
        }
        if (bodyLen > this.maxBytes) {
          this.reset();
          throw new FrameDecodeError(
            'FRAME_TOO_LARGE',
            `Incoming frame length ${bodyLen} exceeds maximum ${this.maxBytes} bytes`,
          );
        }
        this.expectedBodyLen = bodyLen;
      }

      if (this.bufferedBytes < this.expectedBodyLen) {
        break;
      }

      const bodyBuf = this.consumeBytes(this.expectedBodyLen);
      this.expectedBodyLen = null;

      let parsed: unknown;
      try {
        parsed = JSON.parse(UTF8_DECODER.decode(bodyBuf));
      } catch {
        this.reset();
        throw new FrameDecodeError('FRAME_INVALID_JSON', 'Frame body is not valid UTF-8 JSON');
      }

      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.reset();
        throw new FrameDecodeError('FRAME_INVALID_JSON', 'Frame body must be a JSON object');
      }
      frames.push(parsed);
    }

    return frames;
  }

  reset(): void {
    this.chunks.length = 0;
    this.bufferedBytes = 0;
    this.expectedBodyLen = null;
  }
}
