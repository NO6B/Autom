import { describe, expect, it } from 'vitest';
import { reportToSarif } from '../../popup/exportReport';
import type {
  CookieSnapshot,
  NetworkExchangeSample,
  PageSnapshot,
  TabNetworkCapture,
} from '../../types/audit';
import { findingFingerprint, runAudit } from '../auditEngine';
import { scanBaasAuthAndSw } from '../baasAndSwScanner';
import { scanCookiesAndStorage } from '../cookiesScanner';
import {
  extractDiscoveredEndpoints,
  scanDomAndClient,
} from '../domAndClientScanner';
import { scanHeaders } from '../headersScanner';
import { scanLibraries } from '../librariesScanner';
import { scanNetworkExchanges } from '../networkBodyScanner';
import { scanSecrets } from '../secretsScanner';

function makeBaseSnapshot(overrides: Partial<PageSnapshot> = {}): PageSnapshot {
  return {
    url: 'https://example-vibe.app/',
    origin: 'https://example-vibe.app',
    protocol: 'https:',
    hostname: 'example-vibe.app',
    title: 'My Vibe App',
    htmlLength: 1000,
    htmlSample: '<html><body><h1>Hello</h1></body></html>',
    htmlComments: [],
    metaTags: [],
    scripts: [],
    stylesheetsWithoutSri: [],
    forms: [],
    unsafeTargetBlankLinks: [],
    iframes: [],
    mixedContent: [],
    storageEntries: [],
    documentCookieNames: [],
    thirdPartyOrigins: [],
    serviceWorkers: [],
    globalHints: {
      hasNextData: false,
      nextDataSample: null,
      hasNuxtData: false,
      nuxtDataSample: null,
      hasReactDevtoolsHook: false,
      hasVueDevtools: false,
      exposedEnvObjects: [],
    },
    collectedAt: '2026-12-01T00:00:00.000Z',
    collectDurationMs: 12,
    ...overrides,
  };
}

function makeFakeJwt(
  payload: Record<string, unknown>,
  alg = 'HS256',
  sig = 'fakeSig1234567890'
): string {
  const b64 = (obj: unknown) =>
    Buffer.from(JSON.stringify(obj))
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  return `${b64({ alg, typ: 'JWT' })}.${b64(payload)}.${sig}`;
}

describe('VibeSec Pro Scanners', () => {
  it('detects missing headers, CSP bypass-prone CDNs, and Cache-Control issues', () => {
    const snap = makeBaseSnapshot();
    const res = scanHeaders(
      snap,
      [
        {
          name: 'Content-Security-Policy',
          value: "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net",
        },
        { name: 'Set-Cookie', value: 'sid=abc; Path=/' },
        { name: 'X-Powered-By', value: 'Express' },
      ],
      []
    );
    const ruleIds = res.findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('HDR-002');
    expect(ruleIds).toContain('HDR-011');
    expect(ruleIds).toContain('HDR-009');
    expect(
      res.cspBreakdown.some(
        (d) => d.directive === 'script-src' && d.status === 'warn'
      )
    ).toBe(true);
  });

  it('detects Supabase service_role, JWT alg:none, entropy secrets, and SourceMap secrets', () => {
    const svcJwt = makeFakeJwt({ iss: 'supabase', role: 'service_role' });
    const noneJwt = makeFakeJwt({ sub: 'admin' }, 'none', '');
    const fakeOpenAi = 'sk-proj-abcdefghijklmnopqrstuvwxyz123456';
    const highEntropySecret = 'a9F3kL8pQ2zX7mN4vB6cR1wT5yU0jH';
    const fakeAnthropicInMap = 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456';
    const snap = makeBaseSnapshot({
      scripts: [
        {
          src: 'https://example-vibe.app/app.js',
          inline: false,
          discoverySource: 'performance',
          hasIntegrity: false,
          isHttps: true,
          isCrossOrigin: false,
          sourceMapUrl: 'app.js.map',
          sourceMapVerified: {
            accessible: true,
            hasSourcesContent: true,
            sourcesCount: 12,
            sourcesPreview: ['src/App.tsx', 'src/lib/ai.ts'],
            contentSample: `const claude = "${fakeAnthropicInMap}";`,
          },
          byteLength: 300,
          contentSample: `line1;\nconst s="${svcJwt}";\nconst n="${noneJwt}";\nconst k="${fakeOpenAi}";\nconst jwt_secret="${highEntropySecret}";\nconst dummy="your_api_key_here_placeholder";`,
        },
      ],
    });

    const findings = scanSecrets(snap);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('SEC-013');
    expect(ruleIds).toContain('SEC-018');
    expect(ruleIds).toContain('SEC-001');
    expect(ruleIds).toContain('SEC-002'); // Found inside verified sourceMap content!
    expect(ruleIds).toContain('SEC-017');

    for (const f of findings) {
      expect(f.evidence).not.toContain(fakeOpenAi);
      expect(f.evidence).not.toContain(svcJwt);
      expect(f.evidence).not.toContain(highEntropySecret);
      expect(f.evidence).not.toContain(fakeAnthropicInMap);
      expect(f.line).toBeGreaterThan(0);
    }
  });

  it('detects insecure cookies and JWT in localStorage', () => {
    const jwt = makeFakeJwt({ sub: 'user_123', role: 'authenticated' });
    const snap = makeBaseSnapshot({
      storageEntries: [
        {
          storageType: 'localStorage',
          key: 'sb-auth-token',
          rawValue: jwt,
          valuePreview: jwt.slice(0, 20),
          size: jwt.length,
        },
      ],
    });
    const cookies: CookieSnapshot[] = [
      {
        name: 'session_id',
        domain: '.example-vibe.app',
        path: '/',
        secure: false,
        httpOnly: false,
        sameSite: 'no_restriction',
        session: true,
        valuePreview: 'abc***',
        valueLength: 32,
      },
    ];

    const findings = scanCookiesAndStorage(snap, cookies);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('COOKIE-001');
    expect(ruleIds).toContain('COOKIE-002');
    expect(ruleIds).toContain('COOKIE-003');
    expect(ruleIds).toContain('COOKIE-004');
    expect(ruleIds).toContain('STOR-001');
  });

  it('detects DOM sinks, verified sourceMap exposure, prototype pollution, ws://, and API endpoints', () => {
    const snap = makeBaseSnapshot({
      scripts: [
        {
          src: 'https://cdn.example.com/lib.js',
          inline: false,
          discoverySource: 'modulepreload',
          hasIntegrity: false,
          isHttps: true,
          isCrossOrigin: true,
          sourceMapUrl: 'lib.js.map',
          sourceMapVerified: {
            accessible: true,
            hasSourcesContent: true,
            sourcesCount: 5,
            sourcesPreview: ['src/index.ts'],
            contentSample: '',
          },
          byteLength: 500,
          contentSample:
            'el.innerHTML = data; eval(x); obj["__proto__"] = y; const ws="ws://api.prod.com/live"; fetch("/api/users/me"); fetch("/graphql");',
        },
      ],
    });

    const findings = scanDomAndClient(snap);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('DOM-001');
    expect(ruleIds).toContain('DOM-002');
    expect(ruleIds).toContain('DOM-009');
    expect(ruleIds).toContain('DOM-011');
    expect(ruleIds).toContain('DOM-007');
    const cfg = findings.find((f) => f.ruleId === 'CFG-001');
    expect(cfg?.severity).toBe('high');
    expect(cfg?.evidence).toContain('src/index.ts');

    const endpoints = extractDiscoveredEndpoints(snap);
    expect(endpoints.some((e) => e.endpoint === '/api/users/me')).toBe(true);
    expect(endpoints.some((e) => e.kind === 'graphql')).toBe(true);
    expect(endpoints.some((e) => e.kind === 'websocket')).toBe(true);
  });

  it('detects live API runtime leaks (excessive data, stack trace, GraphQL introspection, uncached auth)', () => {
    const exchanges: NetworkExchangeSample[] = [
      {
        id: '1',
        url: 'https://example-vibe.app/api/users',
        method: 'GET',
        status: 200,
        mimeType: 'application/json',
        hasAuthRequestHeader: true,
        responseCacheControl: 'public, max-age=60',
        responseBodySample: '{"id":1,"email":"a@b.com","passwordHash":"$2b$10$abc"}',
        capturedAt: '2026-12-01T00:00:00Z',
      },
      {
        id: '2',
        url: 'https://example-vibe.app/api/orders',
        method: 'POST',
        status: 500,
        mimeType: 'application/json',
        hasAuthRequestHeader: false,
        responseCacheControl: '',
        responseBodySample:
          '{"error":"PrismaClientKnownRequestError at node_modules/@prisma/client/runtime.js:12:4"}',
        capturedAt: '2026-12-01T00:00:00Z',
      },
      {
        id: '3',
        url: 'https://example-vibe.app/graphql',
        method: 'POST',
        status: 200,
        mimeType: 'application/json',
        hasAuthRequestHeader: false,
        responseCacheControl: '',
        responseBodySample: '{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
        capturedAt: '2026-12-01T00:00:00Z',
      },
    ];

    const findings = scanNetworkExchanges(exchanges, false);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('API-001');
    expect(ruleIds).toContain('API-002');
    expect(ruleIds).toContain('API-003');
    expect(ruleIds).toContain('API-004');
  });

  it('detects vulnerable JS libraries, computes scan diff, and exports valid SARIF 2.1.0', () => {
    const snap = makeBaseSnapshot({
      scripts: [
        {
          src: 'https://example-vibe.app/vendor/lodash-4.17.15.min.js',
          inline: false,
          discoverySource: 'performance',
          hasIntegrity: false,
          isHttps: true,
          isCrossOrigin: false,
          sourceMapUrl: null,
          byteLength: 1000,
          contentSample: '/*! lodash 4.17.15 */',
        },
      ],
    });

    const libAudit = scanLibraries(snap);
    expect(libAudit.libraries[0].name).toBe('Lodash');
    expect(libAudit.libraries[0].vulnerable).toBe(true);
    expect(libAudit.findings[0].ruleId).toBe('SUP-001');

    const net: TabNetworkCapture = {
      mainUrl: 'https://example-vibe.app/',
      statusCode: 200,
      headers: [
        {
          name: 'Content-Security-Policy',
          value: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        },
        { name: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        { name: 'X-Frame-Options', value: 'DENY' },
        { name: 'X-Content-Type-Options', value: 'nosniff' },
        { name: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      ],
      setCookieHeaders: [],
      corsObservations: [],
      capturedAt: '2026-12-01T00:00:00.000Z',
    };

    const first = runAudit(snap, net, [], 15);
    expect(first.stats.lazyChunksScanned).toBe(1);
    for (const f of first.findings) {
      expect(f.verificationSteps?.length).toBeGreaterThan(0);
    }

    const second = runAudit(snap, net, [], 15, [], {
      score: 50,
      scannedAt: '2026-11-30T00:00:00.000Z',
      findingFingerprints: ['OLD-001::x::Old issue', findingFingerprint(first.findings[0])],
    });
    expect(second.diff?.resolvedCount).toBe(1);
    expect(second.diff?.newCount).toBe(first.findings.length - 1);

    const sarif = JSON.parse(reportToSarif(second)) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    // Test ignoredRuleIds filtering
    const ignored = runAudit(snap, net, [], 15, [], null, ['SUP-001']);
    expect(ignored.ignoredCount).toBe(1);
    expect(ignored.findings.some((f) => f.ruleId === 'SUP-001')).toBe(false);
  });

  it('detects Service Worker caching API, Firebase, NextAuth cookies, Clerk test key, and Swagger routes', () => {
    const snap = makeBaseSnapshot({
      serviceWorkers: [
        {
          scriptUrl: 'https://example-vibe.app/sw.js',
          scope: 'https://example-vibe.app/',
          contentSample:
            'self.addEventListener("fetch", e => caches.open("v1").then(c => c.put(e.request, res))); // handles /api/data',
        },
      ],
      scripts: [
        {
          src: 'https://example-vibe.app/main.js',
          inline: false,
          discoverySource: 'dom',
          hasIntegrity: false,
          isHttps: true,
          isCrossOrigin: false,
          sourceMapUrl: null,
          byteLength: 200,
          contentSample:
            'const db="https://myproj.firebaseio.com"; const ck="pk_test_abcdefghijklmnopqrstuvwxyz"; fetch("/swagger");',
        },
      ],
    });
    const cookies: CookieSnapshot[] = [
      {
        name: 'next-auth.session-token',
        domain: 'example-vibe.app',
        path: '/',
        secure: true,
        httpOnly: true,
        sameSite: 'lax',
        session: true,
        valuePreview: 'tok***',
        valueLength: 40,
      },
    ];

    const findings = scanBaasAuthAndSw(snap, cookies);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('SW-001');
    expect(ruleIds).toContain('BAAS-001');
    expect(ruleIds).toContain('BAAS-002');
    expect(ruleIds).toContain('BAAS-003');
    expect(ruleIds).toContain('CFG-005');
    for (const f of findings) {
      expect(f.attackScenario.length).toBeGreaterThan(20);
    }
  });
});
