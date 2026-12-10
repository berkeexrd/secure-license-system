import http from 'node:http';

/**
 * Start a real loopback HTTP receiver for Standard Webhooks delivery, rotation,
 * retry (`500`), redirect (`302`), and latency tests.
 *
 * @param {{
 *   host?: string,
 *   port?: number,
 *   handler?: (entry: object, req: http.IncomingMessage, res: http.ServerResponse) => void|Promise<void>
 * }} [options={}]
 */
export async function startWebhookReceiver({ host = '127.0.0.1', port = 0, handler } = {}) {
  const received = [];
  const waiters = new Set();
  const activeTimers = new Set();
  const sockets = new Set();

  let customHandler = typeof handler === 'function' ? handler : null;
  let mode = {
    type: 'status',
    status: 200,
    body: { received: true },
    headers: {},
    location: null,
    delayMs: 0,
  };
  let closePromise = null;

  function notifyWaiters(entry) {
    for (const waiter of [...waiters]) {
      let matched = false;
      try {
        matched = Boolean(waiter.predicate(entry, received));
      } catch (err) {
        waiters.delete(waiter);
        clearTimeout(waiter.timer);
        waiter.reject(err);
        continue;
      }
      if (matched) {
        waiters.delete(waiter);
        clearTimeout(waiter.timer);
        waiter.resolve(entry);
      }
    }
  }

  function delayCancelable(ms) {
    if (!ms || ms <= 0) return Promise.resolve(true);
    return new Promise((resolve) => {
      const entry = {
        resolve,
        timer: setTimeout(() => {
          activeTimers.delete(entry);
          resolve(true);
        }, ms),
      };
      entry.timer.unref();
      activeTimers.add(entry);
    });
  }

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    req.on('data', (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    req.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(400);
        res.end();
      }
    });

    req.on('end', async () => {
      const rawBody = Buffer.concat(chunks);
      const text = rawBody.toString('utf8');
      let json = null;
      if (text.length > 0) {
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
      }

      const entry = {
        method: req.method || 'GET',
        url: req.url || '/',
        headers: { ...req.headers },
        rawBody,
        text,
        json,
        receivedAt: Date.now(),
      };
      received.push(entry);
      notifyWaiters(entry);

      try {
        if (mode.delayMs > 0) {
          const proceeded = await delayCancelable(mode.delayMs);
          if (!proceeded || res.destroyed) return;
        }

        if (customHandler) {
          await customHandler(entry, req, res);
          if (!res.writableEnded && !res.destroyed) {
            res.end();
          }
          return;
        }

        if (mode.type === 'redirect' && mode.location) {
          const status = mode.status || 302;
          res.writeHead(status, {
            location: mode.location,
            'content-type': 'text/plain; charset=utf-8',
            ...(mode.headers || {}),
          });
          res.end(`Redirecting to ${mode.location}`);
          return;
        }

        const status = mode.status ?? 200;
        const payload = mode.body;
        if (Buffer.isBuffer(payload)) {
          res.writeHead(status, {
            'content-type': 'application/octet-stream',
            ...(mode.headers || {}),
          });
          res.end(payload);
        } else if (typeof payload === 'string') {
          res.writeHead(status, {
            'content-type': 'text/plain; charset=utf-8',
            ...(mode.headers || {}),
          });
          res.end(payload);
        } else if (payload === undefined || payload === null) {
          res.writeHead(status, { ...(mode.headers || {}) });
          res.end();
        } else {
          const bodyBytes = Buffer.from(JSON.stringify(payload), 'utf8');
          res.writeHead(status, {
            'content-type': 'application/json; charset=utf-8',
            'content-length': String(bodyBytes.byteLength),
            ...(mode.headers || {}),
          });
          res.end(bodyBytes);
        }
      } catch (err) {
        if (!res.headersSent && !res.destroyed) {
          res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
          res.end(err?.message || 'webhook receiver handler error');
        }
      }
    });
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}`;

  function setMode(nextMode) {
    if (typeof nextMode === 'number') {
      mode = { ...mode, type: 'status', status: nextMode, location: null };
    } else if (nextMode && typeof nextMode === 'object') {
      mode = { ...mode, ...nextMode };
    } else {
      throw new TypeError('setMode expects a status code number or mode config object.');
    }
  }

  function setStatus(status, body = status >= 500 ? { error: 'simulated failure' } : { received: true }) {
    mode = { ...mode, type: 'status', status, body, location: null };
  }

  function setRedirect(targetUrl, status = 302) {
    if (typeof targetUrl !== 'string' || targetUrl.length === 0) {
      throw new TypeError('setRedirect requires a non-empty target URL.');
    }
    mode = { ...mode, type: 'redirect', status, location: targetUrl };
  }

  function setDelay(delayMs) {
    if (!Number.isFinite(delayMs) || delayMs < 0) {
      throw new RangeError(`delayMs must be a non-negative finite number (got ${delayMs}).`);
    }
    mode = { ...mode, delayMs };
  }

  function setHandler(fn) {
    customHandler = typeof fn === 'function' ? fn : null;
  }

  function clear() {
    received.length = 0;
  }

  function waitForDelivery(predicate = () => true, timeoutMs = 10_000) {
    for (const existing of received) {
      if (predicate(existing, received)) {
        return Promise.resolve(existing);
      }
    }
    return new Promise((resolve, reject) => {
      const waiter = {
        predicate,
        resolve,
        reject,
        timer: setTimeout(() => {
          waiters.delete(waiter);
          reject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for webhook delivery (${received.length} total captured).`,
            ),
          );
        }, timeoutMs),
      };
      waiter.timer.unref();
      waiters.add(waiter);
    });
  }

  function close() {
    if (closePromise) return closePromise;
    closePromise = new Promise((resolve) => {
      for (const t of activeTimers) {
        clearTimeout(t.timer);
        t.resolve(false);
      }
      activeTimers.clear();

      for (const waiter of waiters) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error('Webhook receiver closed while waiting for delivery.'));
      }
      waiters.clear();

      server.close(() => resolve());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      for (const socket of sockets) {
        socket.destroy();
      }
    });
    return closePromise;
  }

  return {
    server,
    host,
    port: actualPort,
    url,
    received,
    setMode,
    setStatus,
    setRedirect,
    setDelay,
    setHandler,
    clear,
    waitForDelivery,
    close,
  };
}
