import type {
  FormSnapshot,
  HighlightTarget,
  IframeSnapshot,
  LinkIssue,
  MixedContentAsset,
  PageSnapshot,
  RuntimeMessage,
  ScriptAsset,
  ServiceWorkerSample,
  StorageEntry,
} from '../types/audit';

const MAX_SAME_ORIGIN_SCRIPTS_TO_FETCH = 45;
const MAX_SOURCEMAPS_TO_VERIFY = 5;
const FETCH_CONCURRENCY = 6;
const MAX_SCRIPT_SAMPLE_BYTES = 600_000;
const MAX_SOURCEMAP_BYTES = 1_500_000;
const MAX_SOURCEMAP_CONTENT_SAMPLE = 150_000;
const MAX_HTML_SAMPLE_BYTES = 350_000;
const MAX_STORAGE_VALUE_BYTES = 30_000;

function redactPreview(val: string, maxLen = 64): string {
  if (val.length <= maxLen) return val;
  return `${val.slice(0, maxLen)}… (${val.length} chars)`;
}

function extractHtmlComments(): string[] {
  const comments: string[] = [];
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  let node: Node | null;
  while ((node = walker.nextNode())) {
    const text = (node.nodeValue ?? '').trim();
    if (text.length > 0) {
      comments.push(text.slice(0, 350));
    }
    if (comments.length >= 120) break;
  }
  return comments;
}

function extractSourceMapUrl(code: string): string | null {
  const match = code.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/);
  return match ? match[1] : null;
}

function collectStorage(
  storage: Storage,
  storageType: 'localStorage' | 'sessionStorage'
): StorageEntry[] {
  const entries: StorageEntry[] = [];
  try {
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (!key) continue;
      const raw = storage.getItem(key) ?? '';
      entries.push({
        storageType,
        key,
        rawValue: raw.slice(0, MAX_STORAGE_VALUE_BYTES),
        valuePreview: redactPreview(raw, 80),
        size: raw.length,
      });
    }
  } catch {
    // Storage access may be restricted in sandboxed contexts
  }
  return entries;
}

function collectForms(): FormSnapshot[] {
  const forms = Array.from(document.querySelectorAll('form'));
  return forms.map((form, idx) => {
    const actionAttr = form.getAttribute('action') ?? '';
    const resolvedAction = form.action || window.location.href;
    const method = (form.getAttribute('method') || 'GET').toUpperCase();
    const hasPasswordField = Boolean(
      form.querySelector('input[type="password"]')
    );
    const hiddenInputs = Array.from(
      form.querySelectorAll('input[type="hidden"]')
    );
    const hasHiddenTokenField = hiddenInputs.some((inp) => {
      const name = (inp.getAttribute('name') || '').toLowerCase();
      return (
        name.includes('csrf') ||
        name.includes('xsrf') ||
        name.includes('token') ||
        name.includes('_authenticity') ||
        name.includes('nonce')
      );
    });
    const sensitiveInputs = Array.from(
      form.querySelectorAll(
        'input[type="password"], input[name*="card" i], input[name*="cvv" i], input[name*="secret" i]'
      )
    );
    const autocompleteOffOnSensitive =
      sensitiveInputs.length === 0 ||
      sensitiveInputs.every((el) => {
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        return (
          ac === 'off' || ac === 'new-password' || ac === 'current-password'
        );
      });

    const isInsecureHttpAction =
      window.location.protocol === 'https:' &&
      resolvedAction.toLowerCase().startsWith('http://');

    const idPart = form.id ? `#${form.id}` : '';
    const classPart =
      form.className && typeof form.className === 'string'
        ? `.${form.className.trim().split(/\s+/).slice(0, 2).join('.')}`
        : '';

    return {
      action: actionAttr || resolvedAction,
      method,
      hasPasswordField,
      hasHiddenTokenField,
      autocompleteOffOnSensitive,
      isInsecureHttpAction,
      selector: `form${idPart}${classPart} (#${idx + 1})`,
    };
  });
}

function collectUnsafeLinks(): LinkIssue[] {
  const links = Array.from(document.querySelectorAll('a[target="_blank"]'));
  const issues: LinkIssue[] = [];
  for (const a of links) {
    const href = a.getAttribute('href') || '';
    if (!href || href.startsWith('#') || href.startsWith('/')) continue;
    try {
      const parsed = new URL(href, window.location.href);
      if (parsed.origin === window.location.origin) continue;
    } catch {
      continue;
    }
    const rel = (a.getAttribute('rel') || '').toLowerCase();
    const tokens = rel.split(/\s+/).filter(Boolean);
    if (!tokens.includes('noopener')) {
      issues.push({
        href,
        text: (a.textContent || '').trim().slice(0, 80) || '(sans texte)',
        rel: rel || '(aucun)',
      });
    }
  }
  return issues.slice(0, 60);
}

function collectMixedContent(): MixedContentAsset[] {
  if (window.location.protocol !== 'https:') return [];
  const items: MixedContentAsset[] = [];
  const selectors: Array<{ selector: string; attr: string; tag: string }> = [
    { selector: 'script[src^="http://"]', attr: 'src', tag: 'script' },
    { selector: 'link[href^="http://"]', attr: 'href', tag: 'link' },
    { selector: 'iframe[src^="http://"]', attr: 'src', tag: 'iframe' },
    { selector: 'img[src^="http://"]', attr: 'src', tag: 'img' },
    {
      selector:
        'video[src^="http://"], audio[src^="http://"], source[src^="http://"]',
      attr: 'src',
      tag: 'media',
    },
    { selector: 'form[action^="http://"]', attr: 'action', tag: 'form' },
  ];

  for (const { selector, attr, tag } of selectors) {
    const els = Array.from(document.querySelectorAll(selector));
    for (const el of els) {
      const url = el.getAttribute(attr);
      if (url) items.push({ tag, url });
      if (items.length >= 60) return items;
    }
  }
  return items;
}

function collectThirdPartyOrigins(): string[] {
  const origins = new Set<string>();
  const attrs: Array<[string, string]> = [
    ['script[src]', 'src'],
    ['link[href]', 'href'],
    ['iframe[src]', 'src'],
    ['img[src]', 'src'],
    ['form[action]', 'action'],
  ];
  for (const [sel, attr] of attrs) {
    for (const el of Array.from(document.querySelectorAll(sel))) {
      const raw = el.getAttribute(attr);
      if (!raw) continue;
      try {
        const u = new URL(raw, window.location.href);
        if (
          (u.protocol === 'http:' || u.protocol === 'https:') &&
          u.origin !== window.location.origin
        ) {
          origins.add(u.origin);
        }
      } catch {
        // Ignore invalid URLs
      }
    }
  }
  return Array.from(origins).sort();
}

async function fetchWithTimeout(
  url: string,
  timeoutMs = 3500
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      credentials: 'same-origin',
      signal: controller.signal,
    });
    if (!resp.ok) return '';
    return await resp.text();
  } catch {
    return '';
  } finally {
    clearTimeout(timer);
  }
}

async function verifySourceMap(
  scriptUrl: string,
  sourceMapUrl: string
): Promise<ScriptAsset['sourceMapVerified'] | undefined> {
  if (sourceMapUrl.startsWith('data:')) {
    return {
      accessible: true,
      hasSourcesContent: true,
      sourcesCount: 1,
      sourcesPreview: ['(inline data: source map)'],
      contentSample: '',
    };
  }

  let resolvedMap: URL;
  try {
    resolvedMap = new URL(sourceMapUrl, scriptUrl);
  } catch {
    return undefined;
  }

  if (resolvedMap.origin !== window.location.origin) {
    return undefined;
  }

  const raw = await fetchWithTimeout(resolvedMap.href, 2500);
  if (!raw || raw.length > MAX_SOURCEMAP_BYTES) {
    return undefined;
  }

  try {
    const parsed = JSON.parse(raw) as {
      sources?: unknown[];
      sourcesContent?: unknown[];
    };
    const sources = Array.isArray(parsed.sources)
      ? parsed.sources.map((s) => String(s))
      : [];
    const sourcesContent = Array.isArray(parsed.sourcesContent)
      ? parsed.sourcesContent.filter((c): c is string => typeof c === 'string')
      : [];

    if (sources.length === 0 && sourcesContent.length === 0) {
      return undefined;
    }

    return {
      accessible: true,
      hasSourcesContent: sourcesContent.length > 0,
      sourcesCount: sources.length,
      sourcesPreview: sources.slice(0, 8),
      contentSample: sourcesContent
        .join('\n')
        .slice(0, MAX_SOURCEMAP_CONTENT_SAMPLE),
    };
  } catch {
    return undefined;
  }
}

async function collectScriptsParallel(): Promise<ScriptAsset[]> {
  const assets: ScriptAsset[] = [];
  const fetchTargets: Array<{ index: number; url: string }> = [];
  const seenUrls = new Set<string>();

  // 1. DOM <script> tags
  for (const el of Array.from(document.querySelectorAll('script'))) {
    const srcAttr = el.getAttribute('src');
    if (!srcAttr) {
      const text = el.textContent ?? '';
      if (!text.trim()) continue;
      assets.push({
        src: null,
        inline: true,
        discoverySource: 'dom',
        hasIntegrity: false,
        isHttps: window.location.protocol === 'https:',
        isCrossOrigin: false,
        sourceMapUrl: extractSourceMapUrl(text),
        contentSample: text.slice(0, MAX_SCRIPT_SAMPLE_BYTES),
        byteLength: text.length,
      });
      continue;
    }

    let resolvedUrl: URL;
    try {
      resolvedUrl = new URL(srcAttr, window.location.href);
    } catch {
      continue;
    }

    const isCrossOrigin = resolvedUrl.origin !== window.location.origin;
    const isHttps = resolvedUrl.protocol === 'https:';
    const hasIntegrity = Boolean(el.getAttribute('integrity')?.trim());

    const assetIdx = assets.length;
    assets.push({
      src: resolvedUrl.href,
      inline: false,
      discoverySource: 'dom',
      hasIntegrity,
      isHttps,
      isCrossOrigin,
      sourceMapUrl: null,
      contentSample: '',
      byteLength: 0,
    });

    if (
      !isCrossOrigin &&
      resolvedUrl.protocol.startsWith('http') &&
      !seenUrls.has(resolvedUrl.href) &&
      fetchTargets.length < MAX_SAME_ORIGIN_SCRIPTS_TO_FETCH
    ) {
      seenUrls.add(resolvedUrl.href);
      fetchTargets.push({ index: assetIdx, url: resolvedUrl.href });
    }
  }

  // 2. <link rel="modulepreload"> chunks
  for (const link of Array.from(
    document.querySelectorAll('link[rel="modulepreload"][href]')
  )) {
    const href = link.getAttribute('href');
    if (!href) continue;
    try {
      const resolvedUrl = new URL(href, window.location.href);
      if (
        resolvedUrl.origin === window.location.origin &&
        resolvedUrl.protocol.startsWith('http') &&
        !seenUrls.has(resolvedUrl.href) &&
        fetchTargets.length < MAX_SAME_ORIGIN_SCRIPTS_TO_FETCH
      ) {
        seenUrls.add(resolvedUrl.href);
        const assetIdx = assets.length;
        assets.push({
          src: resolvedUrl.href,
          inline: false,
          discoverySource: 'modulepreload',
          hasIntegrity: Boolean(link.getAttribute('integrity')?.trim()),
          isHttps: resolvedUrl.protocol === 'https:',
          isCrossOrigin: false,
          sourceMapUrl: null,
          contentSample: '',
          byteLength: 0,
        });
        fetchTargets.push({ index: assetIdx, url: resolvedUrl.href });
      }
    } catch {
      // Ignore
    }
  }

  // 3. Dynamically loaded lazy chunks observed via Performance Resource Timing
  try {
    const perfEntries = performance.getEntriesByType(
      'resource'
    ) as PerformanceResourceTiming[];
    for (const entry of perfEntries) {
      if (!entry.name) continue;
      const isJsLike =
        entry.initiatorType === 'script' ||
        /\.m?js(?:$|\?)/i.test(entry.name);
      if (!isJsLike) continue;
      try {
        const resolvedUrl = new URL(entry.name, window.location.href);
        if (
          resolvedUrl.origin === window.location.origin &&
          resolvedUrl.protocol.startsWith('http') &&
          !seenUrls.has(resolvedUrl.href) &&
          fetchTargets.length < MAX_SAME_ORIGIN_SCRIPTS_TO_FETCH
        ) {
          seenUrls.add(resolvedUrl.href);
          const assetIdx = assets.length;
          assets.push({
            src: resolvedUrl.href,
            inline: false,
            discoverySource: 'performance',
            hasIntegrity: false,
            isHttps: resolvedUrl.protocol === 'https:',
            isCrossOrigin: false,
            sourceMapUrl: null,
            contentSample: '',
            byteLength: 0,
          });
          fetchTargets.push({ index: assetIdx, url: resolvedUrl.href });
        }
      } catch {
        // Ignore
      }
    }
  } catch {
    // Ignore performance API restrictions
  }

  // Parallel worker pool for fast script retrieval
  let cursor = 0;
  let verifiedMapCount = 0;

  async function worker(): Promise<void> {
    while (cursor < fetchTargets.length) {
      const current = fetchTargets[cursor++];
      const text = await fetchWithTimeout(current.url);
      if (text) {
        const smUrl = extractSourceMapUrl(text);
        assets[current.index].sourceMapUrl = smUrl;
        assets[current.index].contentSample = text.slice(
          0,
          MAX_SCRIPT_SAMPLE_BYTES
        );
        assets[current.index].byteLength = text.length;

        if (smUrl && verifiedMapCount < MAX_SOURCEMAPS_TO_VERIFY) {
          verifiedMapCount++;
          assets[current.index].sourceMapVerified = await verifySourceMap(
            current.url,
            smUrl
          );
        }
      }
    }
  }

  const workers = Array.from(
    { length: Math.min(FETCH_CONCURRENCY, fetchTargets.length) },
    () => worker()
  );
  await Promise.all(workers);

  return assets;
}

async function collectServiceWorkers(): Promise<ServiceWorkerSample[]> {
  const results: ServiceWorkerSample[] = [];
  if (!('serviceWorker' in navigator)) return results;
  try {
    const regs = await navigator.serviceWorker.getRegistrations();
    for (const reg of regs.slice(0, 3)) {
      const sw = reg.active || reg.waiting || reg.installing;
      const scriptUrl = sw?.scriptURL;
      if (!scriptUrl) continue;
      let contentSample = '';
      try {
        const u = new URL(scriptUrl, window.location.href);
        if (u.origin === window.location.origin) {
          const text = await fetchWithTimeout(u.href, 2500);
          contentSample = text.slice(0, 150_000);
        }
      } catch {
        // Ignore
      }
      results.push({
        scriptUrl,
        scope: reg.scope,
        contentSample,
      });
    }
  } catch {
    // Ignore restricted contexts
  }
  return results;
}

async function collectPageSnapshot(): Promise<PageSnapshot> {
  const t0 = performance.now();
  const [scripts, serviceWorkers] = await Promise.all([
    collectScriptsParallel(),
    collectServiceWorkers(),
  ]);

  const stylesheetsWithoutSri = Array.from(
    document.querySelectorAll('link[rel="stylesheet"][href]')
  )
    .filter((link) => {
      const href = link.getAttribute('href') || '';
      try {
        const url = new URL(href, window.location.href);
        return (
          url.origin !== window.location.origin &&
          !link.getAttribute('integrity')?.trim()
        );
      } catch {
        return false;
      }
    })
    .map((link) => link.getAttribute('href') || '');

  const iframes: IframeSnapshot[] = Array.from(
    document.querySelectorAll('iframe')
  ).map((iframe) => {
    const src = iframe.getAttribute('src') || '(about:blank / srcdoc)';
    return {
      src,
      hasSandbox: iframe.hasAttribute('sandbox'),
      sandboxValue: iframe.getAttribute('sandbox') || '',
      isHttp: src.toLowerCase().startsWith('http://'),
    };
  });

  const metaTags = Array.from(document.querySelectorAll('meta'))
    .map((m) => ({
      name:
        m.getAttribute('name') ||
        m.getAttribute('http-equiv') ||
        m.getAttribute('property') ||
        '',
      content: m.getAttribute('content') || '',
    }))
    .filter((m) => m.name && m.content);

  const nextDataEl = document.getElementById('__NEXT_DATA__');
  const nextDataSample = nextDataEl?.textContent
    ? nextDataEl.textContent.slice(0, MAX_SCRIPT_SAMPLE_BYTES)
    : null;

  const nuxtDataEl = document.getElementById('__NUXT_DATA__');
  const nuxtDataSample = nuxtDataEl?.textContent
    ? nuxtDataEl.textContent.slice(0, MAX_SCRIPT_SAMPLE_BYTES)
    : null;

  const documentCookieNames = document.cookie
    ? document.cookie
        .split(';')
        .map((part) => part.split('=')[0]?.trim())
        .filter(Boolean)
    : [];

  const exposedEnvObjects: Array<{ name: string; preview: string }> = [];
  for (const id of ['__ENV', 'env-config', '__APP_CONFIG__', 'app-config']) {
    const el = document.getElementById(id);
    if (el?.textContent) {
      exposedEnvObjects.push({
        name: id,
        preview: el.textContent.slice(0, 8000),
      });
    }
  }

  return {
    url: window.location.href,
    origin: window.location.origin,
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    title: document.title || window.location.hostname,
    htmlLength: document.documentElement?.outerHTML.length ?? 0,
    htmlSample: (document.documentElement?.outerHTML ?? '').slice(
      0,
      MAX_HTML_SAMPLE_BYTES
    ),
    htmlComments: extractHtmlComments(),
    metaTags,
    scripts,
    stylesheetsWithoutSri,
    forms: collectForms(),
    unsafeTargetBlankLinks: collectUnsafeLinks(),
    iframes,
    mixedContent: collectMixedContent(),
    storageEntries: [
      ...collectStorage(window.localStorage, 'localStorage'),
      ...collectStorage(window.sessionStorage, 'sessionStorage'),
    ],
    documentCookieNames,
    thirdPartyOrigins: collectThirdPartyOrigins(),
    serviceWorkers,
    globalHints: {
      hasNextData: Boolean(nextDataEl),
      nextDataSample,
      hasNuxtData: Boolean(nuxtDataEl),
      nuxtDataSample,
      hasReactDevtoolsHook: Boolean(
        document.querySelector('[data-reactroot], #__next')
      ),
      hasVueDevtools: Boolean(document.querySelector('[data-v-app], #__nuxt')),
      exposedEnvObjects,
    },
    collectedAt: new Date().toISOString(),
    collectDurationMs: Math.round(performance.now() - t0),
  };
}

function findHighlightTargets(target: HighlightTarget): Element[] {
  switch (target) {
    case 'insecure-forms':
      return Array.from(document.querySelectorAll('form')).filter((f) => {
        const action = (f.action || window.location.href).toLowerCase();
        const hasPw = Boolean(f.querySelector('input[type="password"]'));
        return (
          (window.location.protocol === 'https:' && action.startsWith('http://')) ||
          (hasPw && window.location.protocol === 'http:')
        );
      });
    case 'csrf-forms':
      return Array.from(document.querySelectorAll('form')).filter((f) => {
        const method = (f.getAttribute('method') || 'GET').toUpperCase();
        if (method !== 'POST') return false;
        const hidden = Array.from(f.querySelectorAll('input[type="hidden"]'));
        return !hidden.some((inp) =>
          /(csrf|xsrf|token|_authenticity|nonce)/i.test(
            inp.getAttribute('name') || ''
          )
        );
      });
    case 'tabnabbing':
      return Array.from(document.querySelectorAll('a[target="_blank"]')).filter(
        (a) => {
          const href = a.getAttribute('href') || '';
          if (!href || href.startsWith('#') || href.startsWith('/')) return false;
          try {
            const parsed = new URL(href, window.location.href);
            if (parsed.origin === window.location.origin) return false;
          } catch {
            return false;
          }
          const tokens = (a.getAttribute('rel') || '')
            .toLowerCase()
            .split(/\s+/);
          return !tokens.includes('noopener');
        }
      );
    case 'unsandboxed-iframes':
      return Array.from(document.querySelectorAll('iframe')).filter(
        (f) => !f.hasAttribute('sandbox')
      );
    case 'mixed-content':
      return Array.from(
        document.querySelectorAll(
          'script[src^="http://"], link[href^="http://"], iframe[src^="http://"], img[src^="http://"], form[action^="http://"]'
        )
      );
  }
}

function highlightElementsOnPage(target: HighlightTarget): number {
  const existing = document.getElementById('__vibesec-highlight-layer');
  if (existing) existing.remove();

  const matches = findHighlightTargets(target).slice(0, 15);
  if (matches.length === 0) return 0;

  const layer = document.createElement('div');
  layer.id = '__vibesec-highlight-layer';
  layer.style.cssText =
    'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';

  const first = matches[0];
  first.scrollIntoView({ behavior: 'smooth', block: 'center' });

  const renderBoxes = () => {
    layer.innerHTML = '';
    for (const el of matches) {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) continue;
      const box = document.createElement('div');
      box.style.cssText = `position:fixed;left:${rect.left - 3}px;top:${rect.top - 3}px;width:${rect.width + 6}px;height:${rect.height + 6}px;border:2px solid #1f5cff;border-radius:8px;background:rgba(31,92,255,0.08);box-shadow:0 0 0 3px rgba(0,180,255,0.2);pointer-events:none;`;
      const tag = document.createElement('span');
      tag.textContent = 'VibeSec';
      tag.style.cssText =
        'position:absolute;top:-18px;left:0;background:#1f5cff;color:#fff;font:700 10px/1 system-ui,sans-serif;padding:3px 6px;border-radius:999px;';
      box.appendChild(tag);
      layer.appendChild(box);
    }
  };

  setTimeout(() => {
    renderBoxes();
    document.body.appendChild(layer);
  }, 220);

  setTimeout(() => {
    layer.remove();
  }, 6000);

  return matches.length;
}

const win = window as unknown as { __vibesecRegistered?: boolean };
if (!win.__vibesecRegistered) {
  win.__vibesecRegistered = true;
  chrome.runtime.onMessage.addListener(
    (message: RuntimeMessage, _sender, sendResponse) => {
      if (message?.type === 'COLLECT_SNAPSHOT') {
        collectPageSnapshot()
          .then((snapshot) => sendResponse({ ok: true, snapshot }))
          .catch((err) =>
            sendResponse({
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            })
          );
        return true;
      }
      if (message?.type === 'HIGHLIGHT_ELEMENTS') {
        const count = highlightElementsOnPage(message.target);
        sendResponse({ ok: true, count });
        return false;
      }
      return false;
    }
  );
}
