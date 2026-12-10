import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { toast } from 'sonner';
import {
  CheckCircle2,
  KeyRound,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import { apiRequest, buildApiUrl } from '@/lib/api';
import { useI18n } from '@/i18n';
import {
  generateCryptoNonceHex,
  verifySignedHttpResponse,
  type HttpSignatureVerificationResult,
} from '@/lib/webcrypto-ed25519';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative, Textarea } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { StatusBadge } from '@/components/ui/status-badge';
import { CopyButton } from '@/components/ui/copy-button';
import type { JwksDocument, ProductRecord } from '@/types/api';

type PlaygroundEndpoint =
  | '/api/v1/client/validate'
  | '/api/v1/client/challenge'
  | '/api/v1/client/activate'
  | '/api/v1/client/heartbeat'
  | '/api/v1/client/deactivate';

const ENDPOINTS: PlaygroundEndpoint[] = [
  '/api/v1/client/validate',
  '/api/v1/client/challenge',
  '/api/v1/client/activate',
  '/api/v1/client/heartbeat',
  '/api/v1/client/deactivate',
];

const DEFAULT_ENDPOINT: PlaygroundEndpoint = '/api/v1/client/validate';
const DEFAULT_PRODUCT_SLUG = 'demo-app';

interface CapturedResponse {
  endpoint: PlaygroundEndpoint;
  status: number;
  responseTime: string;
  rawBytes: Uint8Array;
  bodyText: string;
  dateHeader: string;
  serverTimeHeader: string;
  responseNonceHeader: string;
  digestHeader: string;
  signatureHeader: string;
  contentDigestHeader: string;
  signatureInputHeader: string;
  rfc9421SignatureHeader: string;
  requestNonceSent: string | null;
  targetPath: string;
  targetHost: string;
}

function buildDefaultBody(
  endpoint: PlaygroundEndpoint,
  productSlug: string,
  licenseKey: string = '',
): string {
  const nonce = generateCryptoNonceHex(16);
  const timestamp = Date.now();
  const resolvedProduct = productSlug || 'demo-app';
  const resolvedKey = licenseKey || 'DEMO-00000-00000-00000-00000-00';
  switch (endpoint) {
    case '/api/v1/client/challenge':
      return JSON.stringify({}, null, 2);
    case '/api/v1/client/validate':
      return JSON.stringify(
        {
          product: resolvedProduct,
          licenseKey: resolvedKey,
          clientVersion: '1.0.0',
          nonce,
          timestamp,
        },
        null,
        2,
      );
    case '/api/v1/client/activate':
      return JSON.stringify(
        {
          product: resolvedProduct,
          licenseKey: resolvedKey,
          fingerprint: 'workstation-hwid-001122334455',
          machineName: 'playground-host',
          platform: 'linux',
          clientVersion: '1.0.0',
          nonce,
          timestamp,
        },
        null,
        2,
      );
    case '/api/v1/client/heartbeat':
      return JSON.stringify(
        {
          leaseToken: 'replace-with-active-lease-token',
          rotateToken: false,
          nonce,
          timestamp,
        },
        null,
        2,
      );
    case '/api/v1/client/deactivate':
      return JSON.stringify(
        {
          product: resolvedProduct,
          licenseKey: resolvedKey,
          fingerprint: 'workstation-hwid-001122334455',
          nonce,
          timestamp,
        },
        null,
        2,
      );
  }
}

function patchJsonFields(
  rawJson: string,
  updates: Record<string, string>,
  fallback: () => string,
): string {
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return fallback();
    }
    for (const [k, v] of Object.entries(updates)) {
      parsed[k] = v;
    }
    return JSON.stringify(parsed, null, 2);
  } catch {
    return fallback();
  }
}

export function PlaygroundPage() {
  const { t } = useI18n();
  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [selectedSlug, setSelectedSlug] = useState(DEFAULT_PRODUCT_SLUG);
  const [licenseKeyInput, setLicenseKeyInput] = useState('');
  const [endpoint, setEndpoint] = useState<PlaygroundEndpoint>(DEFAULT_ENDPOINT);
  const [bodyJson, setBodyJson] = useState<string>(() =>
    buildDefaultBody(DEFAULT_ENDPOINT, DEFAULT_PRODUCT_SLUG),
  );
  const productTouchedRef = useRef(false);
  const latestEndpointRef = useRef<PlaygroundEndpoint>(DEFAULT_ENDPOINT);
  const latestLicenseKeyRef = useRef('');
  const [acceptRfc9421, setAcceptRfc9421] = useState(true);
  const [sending, setSending] = useState(false);

  // Live tamper switches — toggling re-runs real crypto.subtle!
  const [tamperBody, setTamperBody] = useState(false);
  const [tamperSignature, setTamperSignature] = useState(false);

  const [captured, setCaptured] = useState<CapturedResponse | null>(null);
  const [jwks, setJwks] = useState<JwksDocument | null>(null);
  const [verification, setVerification] = useState<HttpSignatureVerificationResult | null>(null);

  useEffect(() => {
    let active = true;
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', {
      query: { page: 1, limit: 200, sort: 'createdAt', order: 'desc' },
    })
      .then((res) => {
        if (!active) return;
        setProducts(res.data);
        const firstSlug = res.data[0]?.slug;
        if (!firstSlug || productTouchedRef.current) return;

        setSelectedSlug(firstSlug);
        const currentEndpoint = latestEndpointRef.current;
        if (
          currentEndpoint !== '/api/v1/client/challenge' &&
          currentEndpoint !== '/api/v1/client/heartbeat'
        ) {
          const currentKey = latestLicenseKeyRef.current;
          setBodyJson((curr) =>
            patchJsonFields(curr, { product: firstSlug }, () =>
              buildDefaultBody(currentEndpoint, firstSlug, currentKey),
            ),
          );
        }
      })
      .catch(() => undefined);

    return () => {
      active = false;
    };
  }, []);

  const runVerification = useCallback(
    async (
      cap: CapturedResponse,
      jwksDoc: JwksDocument,
      bodyTamper: boolean,
      sigTamper: boolean,
    ) => {
      const result = await verifySignedHttpResponse({
        method: 'POST',
        requestTargetPath: cap.targetPath,
        host: cap.targetHost,
        rawBodyBytes: cap.rawBytes,
        dateHeader: cap.dateHeader,
        serverTimeHeader: cap.serverTimeHeader,
        responseNonceHeader: cap.responseNonceHeader,
        digestHeader: cap.digestHeader,
        signatureHeader: cap.signatureHeader,
        expectedNonce: cap.requestNonceSent,
        jwks: jwksDoc,
        tamperBody: bodyTamper,
        tamperSignature: sigTamper,
      });
      setVerification(result);
    },
    [],
  );

  // Re-run REAL Web Crypto verification immediately whenever either tamper switch flips!
  useEffect(() => {
    if (captured && jwks) {
      void runVerification(captured, jwks, tamperBody, tamperSignature);
    }
  }, [captured, jwks, tamperBody, tamperSignature, runVerification]);

  const handleEndpointChange = (next: PlaygroundEndpoint) => {
    latestEndpointRef.current = next;
    setEndpoint(next);
    setBodyJson(buildDefaultBody(next, selectedSlug, licenseKeyInput));
  };

  const handleProductChange = (slug: string) => {
    productTouchedRef.current = true;
    setSelectedSlug(slug);
    if (endpoint !== '/api/v1/client/challenge' && endpoint !== '/api/v1/client/heartbeat') {
      setBodyJson((prev) =>
        patchJsonFields(prev, { product: slug }, () =>
          buildDefaultBody(endpoint, slug, licenseKeyInput),
        ),
      );
    }
  };

  const handleLicenseKeyChange = (keyVal: string) => {
    latestLicenseKeyRef.current = keyVal;
    setLicenseKeyInput(keyVal);
    if (endpoint !== '/api/v1/client/challenge' && endpoint !== '/api/v1/client/heartbeat') {
      setBodyJson((prev) =>
        patchJsonFields(prev, { licenseKey: keyVal }, () =>
          buildDefaultBody(endpoint, selectedSlug, keyVal),
        ),
      );
    }
  };

  const handleBodyJsonChange = (raw: string) => {
    setBodyJson(raw);
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (typeof parsed.product === 'string') {
          productTouchedRef.current = true;
          setSelectedSlug(parsed.product);
        }
        if (typeof parsed.licenseKey === 'string') {
          latestLicenseKeyRef.current = parsed.licenseKey;
          setLicenseKeyInput(parsed.licenseKey);
        }
      }
    } catch {
      // Allow in-progress JSON editing
    }
  };

  const handleFreshNonce = () => {
    try {
      const parsed: unknown = JSON.parse(bodyJson);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setBodyJson(buildDefaultBody(endpoint, selectedSlug, licenseKeyInput));
        return;
      }
      const obj = parsed as Record<string, unknown>;
      obj.nonce = generateCryptoNonceHex(16);
      obj.timestamp = Date.now();
      setBodyJson(JSON.stringify(obj, null, 2));
    } catch {
      setBodyJson(buildDefaultBody(endpoint, selectedSlug, licenseKeyInput));
    }
  };

  const handleSend = async () => {
    let parsedUnknown: unknown;
    try {
      parsedUnknown = JSON.parse(bodyJson);
    } catch {
      toast.error(t('playground.invalidJson'));
      return;
    }
    if (!parsedUnknown || typeof parsedUnknown !== 'object' || Array.isArray(parsedUnknown)) {
      toast.error(t('playground.invalidJson'));
      return;
    }
    const parsedBody = parsedUnknown as Record<string, unknown>;

    // Ensure top-level inputs and fresh replay nonce/timestamp are applied cleanly
    const freshNonce = generateCryptoNonceHex(16);
    const freshTimestamp = Date.now();
    if (endpoint !== '/api/v1/client/challenge') {
      if (selectedSlug.trim().length > 0 && endpoint !== '/api/v1/client/heartbeat') {
        parsedBody.product = selectedSlug.trim();
      }
      if (licenseKeyInput.trim().length > 0 && endpoint !== '/api/v1/client/heartbeat') {
        parsedBody.licenseKey = licenseKeyInput.trim();
      }
      if (typeof parsedBody.fingerprint === 'string' && parsedBody.fingerprint.trim() === '') {
        delete parsedBody.fingerprint;
      }
      parsedBody.nonce = freshNonce;
      parsedBody.timestamp = freshTimestamp;
      setBodyJson(JSON.stringify(parsedBody, null, 2));
    }

    setSending(true);
    try {
      const requestNonce =
        typeof parsedBody.nonce === 'string' && parsedBody.nonce.length >= 16
          ? parsedBody.nonce
          : freshNonce;
      const reqHeaders: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Request-Nonce': requestNonce,
        'X-Request-Timestamp': String(
          typeof parsedBody.timestamp === 'number' ? parsedBody.timestamp : freshTimestamp,
        ),
      };
      if (acceptRfc9421) {
        reqHeaders['Accept-Signature'] = 'sig1';
      }

      const url = buildApiUrl(endpoint);
      const targetUrl = new URL(url, window.location.origin);

      const [res, jwksRes] = await Promise.all([
        fetch(url, {
          method: 'POST',
          headers: reqHeaders,
          body: JSON.stringify(parsedBody),
        }),
        fetch(buildApiUrl('/.well-known/jwks.json')).then(
          (r) => r.json() as Promise<JwksDocument>,
        ),
      ]);

      // Capture EXACT wire bytes BEFORE any JSON parsing
      const rawBytes = new Uint8Array(await res.arrayBuffer());
      const bodyText = new TextDecoder().decode(rawBytes);

      const cap: CapturedResponse = {
        endpoint,
        status: res.status,
        responseTime: res.headers.get('x-response-time') ?? '—',
        rawBytes,
        bodyText,
        dateHeader: res.headers.get('date') ?? '',
        serverTimeHeader: res.headers.get('x-server-time') ?? '',
        responseNonceHeader: res.headers.get('x-response-nonce') ?? '',
        digestHeader: res.headers.get('digest') ?? '',
        signatureHeader: res.headers.get('x-license-signature') ?? '',
        contentDigestHeader: res.headers.get('content-digest') ?? '',
        signatureInputHeader: res.headers.get('signature-input') ?? '',
        rfc9421SignatureHeader: res.headers.get('signature') ?? '',
        requestNonceSent: requestNonce,
        targetPath: `${targetUrl.pathname}${targetUrl.search}`,
        targetHost: targetUrl.host.toLowerCase(),
      };

      setJwks(jwksRes);
      setCaptured(cap);
      await runVerification(cap, jwksRes, tamperBody, tamperSignature);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('errors.network'));
    } finally {
      setSending(false);
    }
  };

  const formattedBody = useMemo(() => {
    if (!captured) return '';
    try {
      return JSON.stringify(JSON.parse(captured.bodyText), null, 2);
    } catch {
      return captured.bodyText;
    }
  }, [captured]);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:3000';
  const curlSnippet = `curl -i -X POST "${origin}${endpoint}" \\\n  -H "Content-Type: application/json" \\\n  -H "X-Request-Nonce: $(openssl rand -hex 16)" \\\n  -H "X-Request-Timestamp: $(date +%s000)" \\\n  -d '${bodyJson.replace(/\s+/g, ' ')}'`;
  const nodeSnippet = `import { LicenseClient } from '@sls/sdk-node';\n\nconst client = new LicenseClient({\n  baseUrl: '${origin}',\n  product: '${selectedSlug}',\n  publicKeyB64Url: '${verification?.matchedJwk?.x ?? '<ED25519_JWK_X>'}',\n});\nconst res = await client.validate({ licenseKey: 'YOUR-KEY-HERE', fingerprint: 'hwid-fp' });\nconsole.log(res.valid, res.code);`;
  const cppSnippet = `./client/build/license_cli auth \\\n  --host 127.0.0.1 --port 8443 \\\n  --app "${selectedSlug}" \\\n  --key "YOUR-KEY-HERE" \\\n  --pubkey "${verification?.matchedJwk?.x ?? '<ED25519_JWK_X>'}" \\\n  --json`;
  const pySnippet = `import hashlib, base64, requests\n# Fetch JWKS from ${origin}/.well-known/jwks.json\n# Verify Digest = sha-256=<b64(sha256(resp.content))> and Ed25519 X-License-Signature\nresp = requests.post("${origin}${endpoint}", json=${bodyJson})`;

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader title={t('playground.title')} subtitle={t('playground.subtitle')} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Left Pane: Request Builder */}
        <SpotlightCard className="p-4 sm:p-5">
          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              void handleSend();
            }}
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="pg-endpoint">{t('playground.endpoint')}</Label>
                <SelectNative
                  id="pg-endpoint"
                  value={endpoint}
                  onChange={(e) => handleEndpointChange(e.target.value as PlaygroundEndpoint)}
                  className="font-mono text-xs"
                >
                  {ENDPOINTS.map((ep) => (
                    <option key={ep} value={ep}>
                      POST {ep}
                    </option>
                  ))}
                </SelectNative>
              </div>
              <div className="space-y-1">
                <Label htmlFor="pg-product">{t('common.product')}</Label>
                <Input
                  id="pg-product"
                  name="product"
                  list="pg-product-list"
                  placeholder="product-slug"
                  value={selectedSlug}
                  onChange={(e) => handleProductChange(e.target.value)}
                  className="font-mono text-xs"
                />
                <datalist id="pg-product-list">
                  {products.map((p) => (
                    <option key={p.id} value={p.slug}>
                      {p.name} ({p.slug})
                    </option>
                  ))}
                </datalist>
              </div>
            </div>

            <div className="space-y-1">
              <Label htmlFor="pg-license-key">{t('licenses.col.key')}</Label>
              <Input
                id="pg-license-key"
                name="licenseKey"
                placeholder="DEMO-XXXXX-XXXXX-XXXXX-XXXXX-CC"
                value={licenseKeyInput}
                onChange={(e) => handleLicenseKeyChange(e.target.value)}
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label htmlFor="pg-payload">{t('playground.jsonRequestBody')}</Label>
                <Button size="sm" variant="outline" type="button" onClick={handleFreshNonce}>
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  <span>{t('playground.freshNonce')}</span>
                </Button>
              </div>
              <Textarea
                id="pg-payload"
                rows={9}
                value={bodyJson}
                onChange={(e) => handleBodyJsonChange(e.target.value)}
                className="font-mono text-xs leading-relaxed"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-background px-3 py-2.5">
              <Label htmlFor="pg-rfc9421">{t('playground.acceptRfc9421')}</Label>
              <Switch
                id="pg-rfc9421"
                aria-label={t('playground.acceptRfc9421')}
                checked={acceptRfc9421}
                onCheckedChange={setAcceptRfc9421}
              />
            </div>

            {/* Live Deterministic Tamper Simulation Switches */}
            <div className="space-y-2 rounded-lg border border-border bg-background p-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <ShieldAlert className="h-3.5 w-3.5 text-status-warning-fg" aria-hidden="true" />
                <span>{t('playground.tamperControlsTitle')}</span>
              </div>
              <div className="flex items-center justify-between gap-2 text-xs">
                <Label htmlFor="pg-tamper-body" className="text-foreground">
                  {t('playground.tamperBody')}
                </Label>
                <Switch
                  id="pg-tamper-body"
                  aria-label={t('playground.tamperBody')}
                  checked={tamperBody}
                  onCheckedChange={setTamperBody}
                />
              </div>
              <div className="flex items-center justify-between gap-2 text-xs">
                <Label htmlFor="pg-tamper-sig" className="text-foreground">
                  {t('playground.tamperSignature')}
                </Label>
                <Switch
                  id="pg-tamper-sig"
                  aria-label={t('playground.tamperSignature')}
                  checked={tamperSignature}
                  onCheckedChange={setTamperSignature}
                />
              </div>
            </div>

            <ShimmerButton type="submit" loading={sending} className="w-full">
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>{sending ? t('playground.sending') : t('playground.sendRequest')}</span>
            </ShimmerButton>
          </form>
        </SpotlightCard>

        {/* Right Pane: Real Web Crypto Verification & Inspector */}
        <SpotlightCard className="flex flex-col gap-4 p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <ShieldCheck className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('playground.verdictTitle')}</span>
            </h2>
            {verification ? (
              <div data-testid="playground-verdict">
                <StatusBadge
                  live
                  variant={
                    verification.verdict === 'VALID'
                      ? 'success'
                      : verification.verdict === 'TAMPERED'
                        ? 'danger'
                        : 'warning'
                  }
                  label={
                    verification.verdict === 'VALID'
                      ? `${t('status.valid')} ✓`
                      : verification.verdict === 'TAMPERED'
                        ? `${t('status.tampered')} ✗`
                        : t('status.unavailable')
                  }
                />
              </div>
            ) : null}
          </div>

          {!captured || !verification ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border px-6 py-16 text-center text-xs text-muted-foreground">
              <Terminal className="h-6 w-6 opacity-50" aria-hidden="true" />
              <p className="max-w-sm">{t('playground.emptyPrompt')}</p>
            </div>
          ) : (
            <div className="min-w-0 space-y-4">
              {/* Step-by-step Crypto Checklist */}
              <div className="space-y-1.5 rounded-lg border border-border bg-background p-3">
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                  <span>HTTP {captured.status}</span>
                  <span>X-Response-Time: {captured.responseTime}</span>
                  <span>{t('playground.wireBytes', { bytes: captured.rawBytes.byteLength })}</span>
                </div>
                {verification.steps.map((step) => (
                  <div
                    key={step.id}
                    className="flex items-start gap-2 border-t border-border pt-1.5 text-xs"
                  >
                    {step.passed ? (
                      <CheckCircle2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-success-fg"
                        aria-hidden="true"
                      />
                    ) : (
                      <XCircle
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-danger-fg"
                        aria-hidden="true"
                      />
                    )}
                    <div className="min-w-0 flex-1">
                      <span className="font-mono text-[11px] font-semibold text-foreground">
                        {step.id}
                      </span>
                      <p className="break-all text-[11px] text-muted-foreground">{step.detail}</p>
                    </div>
                  </div>
                ))}
              </div>

              {/* Signed Response Headers */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    {t('playground.responseHeaders')}
                  </span>
                </div>
                <pre className="max-w-full overflow-x-auto rounded-md border border-border bg-background p-2.5 font-mono text-[11px] leading-relaxed text-foreground">
                  {[
                    `X-License-Signature: ${captured.signatureHeader}`,
                    `Digest: ${captured.digestHeader}`,
                    `X-Server-Time: ${captured.serverTimeHeader}`,
                    `X-Response-Nonce: ${captured.responseNonceHeader}`,
                    ...(captured.signatureInputHeader
                      ? [`Signature-Input: ${captured.signatureInputHeader}`]
                      : []),
                    ...(captured.rfc9421SignatureHeader
                      ? [`Signature: ${captured.rfc9421SignatureHeader}`]
                      : []),
                  ].join('\n')}
                </pre>
              </div>

              {/* Canonical 6-Line Signing String */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    {t('playground.canonicalTitle')}
                  </span>
                  <CopyButton value={verification.canonicalString} />
                </div>
                <pre className="max-w-full overflow-x-auto rounded-md border border-border bg-background p-2.5 font-mono text-[11px] leading-relaxed text-foreground">
                  {verification.canonicalString}
                </pre>
              </div>

              {/* Matched JWKS Key */}
              {verification.matchedJwk ? (
                <div className="rounded-md border border-border bg-background p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-medium text-foreground">
                      <KeyRound className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{t('playground.jwksMatched')}</span>
                    </span>
                    <CopyButton value={verification.matchedJwk.x} label="x (pub)" />
                  </div>
                  <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">
                    kid: {verification.matchedJwk.kid}
                    <br />
                    x: {verification.matchedJwk.x}
                  </div>
                </div>
              ) : null}

              {/* Raw Response Body */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    {t('playground.rawResponse')}
                  </span>
                  <CopyButton value={formattedBody} />
                </div>
                <pre className="max-h-52 max-w-full overflow-auto rounded-md border border-border bg-background p-2.5 font-mono text-[11px] text-foreground">
                  {formattedBody}
                </pre>
              </div>
            </div>
          )}
        </SpotlightCard>
      </div>

      {/* SDK / CLI Code Snippets */}
      <SpotlightCard className="p-4 sm:p-5">
        <h3 className="mb-3 text-sm font-semibold text-foreground">{t('playground.sdkSnippets')}</h3>
        <Tabs defaultValue="curl">
          <TabsList>
            <TabsTrigger value="curl">cURL</TabsTrigger>
            <TabsTrigger value="node">Node.js SDK</TabsTrigger>
            <TabsTrigger value="cpp">C++17 CLI</TabsTrigger>
            <TabsTrigger value="python">Python</TabsTrigger>
          </TabsList>
          {(
            [
              ['curl', curlSnippet],
              ['node', nodeSnippet],
              ['cpp', cppSnippet],
              ['python', pySnippet],
            ] as const
          ).map(([tab, code]) => (
            <TabsContent key={tab} value={tab}>
              <div className="relative">
                <div className="absolute right-2 top-2">
                  <CopyButton value={code} label={t('common.copy')} />
                </div>
                <pre className="max-w-full overflow-x-auto rounded-md border border-border bg-background p-3 pr-20 font-mono text-xs text-foreground">
                  {code}
                </pre>
              </div>
            </TabsContent>
          ))}
        </Tabs>
      </SpotlightCard>
    </div>
  );
}
