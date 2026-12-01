import {
  findingFingerprint,
  type PreviousScanRecord,
  runAudit,
} from '../scanners/auditEngine';
import type {
  AuditReport,
  CapturedHeader,
  CookieSnapshot,
  NetworkExchangeSample,
  PageSnapshot,
  RuntimeMessage,
  TabNetworkCapture,
} from '../types/audit';

const HISTORY_STORAGE_KEY = 'vibesec_origin_history';
const IGNORED_STORAGE_KEY = 'vibesec_ignored_rules';

async function loadIgnoredRules(origin: string): Promise<string[]> {
  try {
    const res = await chrome.storage.local.get(IGNORED_STORAGE_KEY);
    const map = (res[IGNORED_STORAGE_KEY] ?? {}) as Record<string, string[]>;
    return map[origin] ?? [];
  } catch {
    return [];
  }
}

async function setIgnoredRule(
  origin: string,
  ruleId: string,
  ignore: boolean
): Promise<string[]> {
  try {
    const res = await chrome.storage.local.get(IGNORED_STORAGE_KEY);
    const map = (res[IGNORED_STORAGE_KEY] ?? {}) as Record<string, string[]>;
    const current = new Set(map[origin] ?? []);
    if (ignore) current.add(ruleId);
    else current.delete(ruleId);
    map[origin] = Array.from(current);
    await chrome.storage.local.set({ [IGNORED_STORAGE_KEY]: map });
    return map[origin];
  } catch {
    return [];
  }
}

async function clearIgnoredRules(origin: string): Promise<void> {
  try {
    const res = await chrome.storage.local.get(IGNORED_STORAGE_KEY);
    const map = (res[IGNORED_STORAGE_KEY] ?? {}) as Record<string, string[]>;
    delete map[origin];
    await chrome.storage.local.set({ [IGNORED_STORAGE_KEY]: map });
  } catch {
    // Ignore
  }
}

async function loadPreviousScan(
  origin: string
): Promise<PreviousScanRecord | null> {
  try {
    const res = await chrome.storage.local.get(HISTORY_STORAGE_KEY);
    const map = (res[HISTORY_STORAGE_KEY] ?? {}) as Record<
      string,
      PreviousScanRecord
    >;
    return map[origin] ?? null;
  } catch {
    return null;
  }
}

async function saveScanHistory(report: AuditReport): Promise<void> {
  try {
    const res = await chrome.storage.local.get(HISTORY_STORAGE_KEY);
    const map = (res[HISTORY_STORAGE_KEY] ?? {}) as Record<
      string,
      PreviousScanRecord
    >;
    map[report.origin] = {
      score: report.score.score,
      scannedAt: report.scannedAt,
      findingFingerprints: report.findings.map(findingFingerprint),
    };
    const entries = Object.entries(map);
    if (entries.length > 40) {
      entries.sort((a, b) =>
        a[1].scannedAt < b[1].scannedAt ? 1 : -1
      );
      const trimmed = Object.fromEntries(entries.slice(0, 40));
      await chrome.storage.local.set({ [HISTORY_STORAGE_KEY]: trimmed });
    } else {
      await chrome.storage.local.set({ [HISTORY_STORAGE_KEY]: map });
    }
  } catch {
    // Ignore storage limits
  }
}

const networkCache = new Map<number, TabNetworkCapture>();
const reportCache = new Map<number, AuditReport>();

function sessionKeyNetwork(tabId: number): string {
  return `vibesec_net_${tabId}`;
}

function sessionKeyReport(tabId: number): string {
  return `vibesec_rep_${tabId}`;
}

async function saveNetworkCapture(
  tabId: number,
  capture: TabNetworkCapture
): Promise<void> {
  networkCache.set(tabId, capture);
  try {
    await chrome.storage.session.set({
      [sessionKeyNetwork(tabId)]: capture,
    });
  } catch {
    // Ignore storage quota errors
  }
}

async function loadNetworkCapture(
  tabId: number
): Promise<TabNetworkCapture | null> {
  const mem = networkCache.get(tabId);
  if (mem) return mem;
  try {
    const res = await chrome.storage.session.get(sessionKeyNetwork(tabId));
    const stored = res[sessionKeyNetwork(tabId)] as
      | TabNetworkCapture
      | undefined;
    if (stored) {
      networkCache.set(tabId, stored);
      return stored;
    }
  } catch {
    // Ignore
  }
  return null;
}

async function saveReport(tabId: number, report: AuditReport): Promise<void> {
  reportCache.set(tabId, report);
  try {
    await chrome.storage.session.set({
      [sessionKeyReport(tabId)]: report,
    });
  } catch {
    // Ignore
  }
}

async function loadReport(tabId: number): Promise<AuditReport | null> {
  const mem = reportCache.get(tabId);
  if (mem) return mem;
  try {
    const res = await chrome.storage.session.get(sessionKeyReport(tabId));
    const stored = res[sessionKeyReport(tabId)] as AuditReport | undefined;
    if (stored) {
      reportCache.set(tabId, stored);
      return stored;
    }
  } catch {
    // Ignore
  }
  return null;
}

function maskCookieValue(val: string): string {
  if (!val) return '(vide)';
  if (val.length <= 10) return `${val.slice(0, 2)}***`;
  return `${val.slice(0, 6)}…${val.slice(-3)}`;
}

function updateBadge(tabId: number, report: AuditReport): void {
  const crit = report.score.counts.critical;
  const high = report.score.counts.high;
  const text = crit > 0 ? `${crit}!` : report.score.grade;
  const color =
    crit > 0
      ? '#ef4444'
      : high > 0
        ? '#f97316'
        : report.score.score >= 85
          ? '#10b981'
          : '#eab308';

  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

// Passively capture HTTP response headers on main document and XHR/fetch requests
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0) return;

    const rawHeaders: CapturedHeader[] = (details.responseHeaders ?? []).map(
      (h) => ({
        name: h.name,
        value: h.value ?? '',
      })
    );

    if (details.type === 'main_frame') {
      const setCookieHeaders = rawHeaders
        .filter((h) => h.name.toLowerCase() === 'set-cookie')
        .map((h) => h.value);

      const capture: TabNetworkCapture = {
        mainUrl: details.url,
        statusCode: details.statusCode,
        headers: rawHeaders,
        setCookieHeaders,
        corsObservations: [],
        capturedAt: new Date().toISOString(),
      };
      void saveNetworkCapture(details.tabId, capture);
      return;
    }

    if (details.type === 'xmlhttprequest') {
      const getVal = (name: string) =>
        rawHeaders.find((h) => h.name.toLowerCase() === name)?.value;
      const allowOrigin = getVal('access-control-allow-origin');
      const allowCredentials = getVal('access-control-allow-credentials');
      const allowMethods = getVal('access-control-allow-methods');

      if (allowOrigin || allowCredentials) {
        void loadNetworkCapture(details.tabId).then((existing) => {
          const base: TabNetworkCapture = existing ?? {
            mainUrl: details.url,
            statusCode: 200,
            headers: [],
            setCookieHeaders: [],
            corsObservations: [],
            capturedAt: new Date().toISOString(),
          };
          if (base.corsObservations.length < 40) {
            base.corsObservations.push({
              url: details.url,
              allowOrigin,
              allowCredentials,
              allowMethods,
              statusCode: details.statusCode,
            });
            void saveNetworkCapture(details.tabId, base);
          }
        });
      }
    }
  },
  { urls: ['http://*/*', 'https://*/*'] },
  ['responseHeaders']
);

chrome.tabs.onRemoved.addListener((tabId) => {
  networkCache.delete(tabId);
  reportCache.delete(tabId);
  chrome.storage.session
    .remove([sessionKeyNetwork(tabId), sessionKeyReport(tabId)])
    .catch(() => {});
});

async function collectSnapshotFromTab(tabId: number): Promise<PageSnapshot> {
  try {
    const resp = (await chrome.tabs.sendMessage(tabId, {
      type: 'COLLECT_SNAPSHOT',
    } satisfies RuntimeMessage)) as {
      ok?: boolean;
      snapshot?: PageSnapshot;
      error?: string;
    };
    if (resp?.ok && resp.snapshot) {
      return resp.snapshot;
    }
  } catch {
    // Content script not yet injected on this tab; inject on demand
  }

  await chrome.scripting.executeScript({
    target: { tabId },
    files: ['content.js'],
  });

  const resp = (await chrome.tabs.sendMessage(tabId, {
    type: 'COLLECT_SNAPSHOT',
  } satisfies RuntimeMessage)) as {
    ok?: boolean;
    snapshot?: PageSnapshot;
    error?: string;
  };

  if (!resp?.ok || !resp.snapshot) {
    throw new Error(
      resp?.error || "Impossible de collecter l'instantané de la page."
    );
  }
  return resp.snapshot;
}

async function getCookiesForUrl(url: string): Promise<CookieSnapshot[]> {
  try {
    const cookies = await chrome.cookies.getAll({ url });
    return cookies.map((c) => ({
      name: c.name,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
      expirationDate: c.expirationDate,
      session: c.session,
      valuePreview: maskCookieValue(c.value),
      valueLength: c.value.length,
    }));
  } catch {
    return [];
  }
}

async function handleRunAudit(
  requestedTabId?: number,
  networkExchanges: NetworkExchangeSample[] = []
): Promise<AuditReport> {
  const start = Date.now();
  let tab: chrome.tabs.Tab | undefined;

  if (typeof requestedTabId === 'number') {
    tab = await chrome.tabs.get(requestedTabId);
  } else {
    const [active] = await chrome.tabs.query({
      active: true,
      currentWindow: true,
    });
    tab = active;
  }

  if (!tab?.id || !tab.url) {
    throw new Error('Aucun onglet actif détecté.');
  }

  if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://')) {
    throw new Error(
      `Les pages internes (${tab.url.split(':')[0]}://) ne peuvent pas être analysées. Ouvre un site web http:// ou https://.`
    );
  }

  const origin = new URL(tab.url).origin;

  const [snapshot, networkCapture, cookies, previousScan, ignoredRules] =
    await Promise.all([
      collectSnapshotFromTab(tab.id),
      loadNetworkCapture(tab.id),
      getCookiesForUrl(tab.url),
      loadPreviousScan(origin),
      loadIgnoredRules(origin),
    ]);

  // Discard stale network capture if user navigated without main_frame match
  const matchedCapture =
    networkCapture &&
    new URL(networkCapture.mainUrl).origin === new URL(snapshot.url).origin
      ? networkCapture
      : null;

  const durationMs = Date.now() - start;
  const report = runAudit(
    snapshot,
    matchedCapture,
    cookies,
    durationMs,
    networkExchanges,
    previousScan,
    ignoredRules
  );
  await Promise.all([saveReport(tab.id, report), saveScanHistory(report)]);
  updateBadge(tab.id, report);
  return report;
}

chrome.runtime.onMessage.addListener(
  (message: RuntimeMessage, _sender, sendResponse) => {
    if (message?.type === 'RUN_AUDIT') {
      handleRunAudit(message.tabId, message.networkExchanges ?? [])
        .then((report) => sendResponse({ ok: true, report }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    }

    if (message?.type === 'GET_LAST_REPORT') {
      (async () => {
        let tabId = message.tabId;
        if (typeof tabId !== 'number') {
          const [active] = await chrome.tabs.query({
            active: true,
            currentWindow: true,
          });
          tabId = active?.id;
        }
        if (typeof tabId !== 'number') {
          sendResponse({ ok: true, report: null });
          return;
        }
        const report = await loadReport(tabId);
        sendResponse({ ok: true, report });
      })().catch(() => sendResponse({ ok: true, report: null }));
      return true;
    }

    if (message?.type === 'TOGGLE_IGNORE_RULE') {
      setIgnoredRule(message.origin, message.ruleId, message.ignore)
        .then(() => handleRunAudit(message.tabId))
        .then((report) => sendResponse({ ok: true, report }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    }

    if (message?.type === 'CLEAR_IGNORED_RULES') {
      clearIgnoredRules(message.origin)
        .then(() => handleRunAudit(message.tabId))
        .then((report) => sendResponse({ ok: true, report }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    }

    return false;
  }
);
