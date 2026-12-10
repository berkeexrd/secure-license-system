import { ProtocolError } from './errors.js';

export const MAX_OUTGOING_FRAME_BYTES = 65_536; // 64 KiB
export const MAX_INCOMING_FRAME_BYTES = 524_288; // 512 KiB

export function encodeFrame(payload: unknown, maxBytes = MAX_OUTGOING_FRAME_BYTES): Buffer {
  const json = JSON.stringify(payload);
  const body = Buffer.from(json, 'utf8');
  if (body.byteLength === 0 || body.byteLength > maxBytes) {
    throw new ProtocolError(
      'FRAME_TOO_LARGE',
      `Encoded Protocol v2 frame length ${body.byteLength} exceeds bounds [1..${maxBytes}]`,
    );
  }
  const out = Buffer.allocUnsafe(4 + body.byteLength);
  out.writeUInt32BE(body.byteLength, 0);
  body.copy(out, 4);
  return out;
}

export class FrameDecoder {
  private readonly maxBytes: number;
  private buf: Buffer = Buffer.alloc(0);

  constructor(maxBytes = MAX_INCOMING_FRAME_BYTES) {
    this.maxBytes = maxBytes;
  }

  push(chunk: Buffer): unknown[] {
    if (chunk.byteLength === 0) return [];
    this.buf = this.buf.byteLength > 0 ? Buffer.concat([this.buf, chunk]) : chunk;

    const frames: unknown[] = [];
    while (this.buf.byteLength >= 4) {
      const frameLen = this.buf.readUInt32BE(0);
      if (frameLen === 0 || frameLen > this.maxBytes) {
        this.reset();
        throw new ProtocolError(
          'INVALID_FRAME_LENGTH',
          `Incoming Protocol v2 frame length ${frameLen} is out of bounds [1..${this.maxBytes}]`,
        );
      }
      if (this.buf.byteLength < 4 + frameLen) {
        break;
      }
      const bodyBuf = this.buf.subarray(4, 4 + frameLen);
      this.buf =
        this.buf.byteLength === 4 + frameLen
          ? Buffer.alloc(0)
          : Buffer.from(this.buf.subarray(4 + frameLen));

      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyBuf.toString('utf8'));
      } catch (err) {
        throw new ProtocolError('MALFORMED_JSON', 'Failed to parse Protocol v2 JSON frame', {
          cause: err,
        });
      }
      frames.push(parsed);
    }

    return frames;
  }

  reset(): void {
    this.buf = Buffer.alloc(0);
  }
}
