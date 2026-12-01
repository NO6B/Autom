import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Cookie,
  Copy,
  Crosshair,
  Download,
  ExternalLink,
  EyeOff,
  Globe,
  KeyRound,
  PackageCheck,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuditReport,
  Category,
  Confidence,
  Finding,
  HighlightTarget,
  NetworkExchangeSample,
  Severity,
} from '../types/audit';
import {
  downloadTextFile,
  reportToMarkdown,
  reportToSarif,
  reportToSuperPrompt,
} from './exportReport';

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critique',
  high: 'Élevée',
  medium: 'Moyenne',
  low: 'Faible',
  info: 'Info',
};

const CONFIDENCE_LABEL: Record<Confidence, string> = {
  high: 'Haute',
  medium: 'Moyenne',
  low: 'À vérifier',
};

type FilterKey =
  | 'all'
  | 'priority'
  | 'secrets'
  | 'headers'
  | 'cookies_storage'
  | 'code_leaks'
  | 'api_transport'
  | 'supply_chain';

interface DiagnosticTile {
  id: Exclude<FilterKey, 'all' | 'priority'>;
  title: string;
  categories: Category[];
  icon: typeof KeyRound;
}

const DIAGNOSTIC_TILES: DiagnosticTile[] = [
  {
    id: 'secrets',
    title: 'Clés & Secrets',
    categories: ['secrets'],
    icon: KeyRound,
  },
  {
    id: 'headers',
    title: 'En-têtes & CSP',
    categories: ['headers'],
    icon: ShieldAlert,
  },
  {
    id: 'cookies_storage',
    title: 'Cookies & Auth',
    categories: ['cookies_storage'],
    icon: Cookie,
  },
  {
    id: 'code_leaks',
    title: 'Code & XSS',
    categories: ['dom_xss', 'config_leaks'],
    icon: Code2,
  },
  {
    id: 'api_transport',
    title: 'API & Réseau',
    categories: ['api_runtime', 'transport_cors'],
    icon: Globe,
  },
  {
    id: 'supply_chain',
    title: 'Libs & Supply',
    categories: ['supply_chain'],
    icon: PackageCheck,
  },
];

type MainSection = 'home' | 'findings' | 'tech';
type TechTab = 'headers' | 'cookies' | 'surface';

function BrandMark() {
  return (
    <svg
      className="brand-mark"
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient
          id="vsecBrandGrad"
          x1="4"
          y1="4"
          x2="60"
          y2="60"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#1F5CFF" />
          <stop offset="100%" stopColor="#00B4FF" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill="url(#vsecBrandGrad)" />
      <path
        d="M32 13.5L47.5 19.5V31.5C47.5 41.2 40.9 48.8 32 51.5C23.1 48.8 16.5 41.2 16.5 31.5V19.5L32 13.5Z"
        stroke="#FFFFFF"
        strokeWidth="3.8"
        strokeLinejoin="round"
      />
      <path
        d="M26 32.5L30.2 36.7L38.8 27.6"
        stroke="#FFFFFF"
        strokeWidth="3.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ScoreRing({ score, grade }: { score: number; grade: string }) {
  const radius = 27;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  const strokeColor =
    score >= 85
      ? '#059669'
      : score >= 70
        ? '#d97706'
        : score >= 50
          ? '#ea580c'
          : '#dc2626';

  return (
    <div className="ring" aria-label={`Score ${score} sur 100, note ${grade}`}>
      <svg width="68" height="68" viewBox="0 0 68 68">
        <circle
          cx="34"
          cy="34"
          r={radius}
          fill="none"
          stroke="#eef2f8"
          strokeWidth="6"
        />
        <circle
          cx="34"
          cy="34"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="ring-center">
        <div className="ring-grade" style={{ color: strokeColor }}>
          {grade}
        </div>
        <div className="ring-score">{score}</div>
      </div>
    </div>
  );
}

function getHeroVerdict(report: AuditReport): {
  title: string;
  desc: string;
} {
  const { critical, high, medium } = report.score.counts;
  if (critical > 0) {
    return {
      title: `${critical} faille${critical > 1 ? 's' : ''} critique${critical > 1 ? 's' : ''}`,
      desc: 'Secrets ou vulnérabilités exposés à corriger immédiatement.',
    };
  }
  if (high > 0) {
    return {
      title: `${high} point${high > 1 ? 's' : ''} prioritaire${high > 1 ? 's' : ''}`,
      desc: 'Failles importantes détectées avant mise en production.',
    };
  }
  if (medium > 0) {
    return {
      title: `Bon niveau · ${medium} réglage${medium > 1 ? 's' : ''}`,
      desc: 'Aucune faille critique, quelques protections à renforcer.',
    };
  }
  return {
    title: 'Posture saine',
    desc: 'Aucun problème majeur détecté sur cette page.',
  };
}

function FindingRow({
  finding,
  proMode,
  defaultExpanded,
  onIgnoreRule,
  onHighlight,
}: {
  finding: Finding;
  proMode: boolean;
  defaultExpanded: boolean;
  onIgnoreRule: (ruleId: string) => void;
  onHighlight: (target: HighlightTarget) => Promise<number>;
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [highlightNote, setHighlightNote] = useState<string | null>(null);

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(finding.aiPrompt);
      setCopiedPrompt(true);
      setTimeout(() => setCopiedPrompt(false), 1800);
    } catch {
      // Ignore
    }
  };

  const triggerHighlight = async () => {
    if (!finding.highlightTarget) return;
    const count = await onHighlight(finding.highlightTarget);
    setHighlightNote(
      count > 0 ? `Surligné (${count})` : 'Élément non visible'
    );
    setTimeout(() => setHighlightNote(null), 2400);
  };

  return (
    <article className="finding">
      <button
        type="button"
        className="finding-trigger"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
      >
        <div className="finding-head-left">
          <span
            className={`dot dot-${finding.severity}`}
            title={SEVERITY_LABEL[finding.severity]}
          />
          <span className="finding-title">{finding.title}</span>
          {finding.isNewSinceLastScan && (
            <span className="new-dot-tag">Nouvelle</span>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
          <span className="finding-tag">
            {proMode
              ? `${finding.cwe}${finding.line ? ` · L${finding.line}` : ''}`
              : SEVERITY_LABEL[finding.severity]}
          </span>
          {expanded ? (
            <ChevronDown size={15} color="#64748b" />
          ) : (
            <ChevronRight size={15} color="#64748b" />
          )}
        </div>
      </button>

      {expanded && (
        <div className="finding-panel">
          <div style={{ fontSize: 12.5, color: 'var(--ink-2)' }}>
            {finding.summary}
          </div>

          <div>
            <div className="section-label">
              Impact
              {proMode
                ? ` · ${finding.ruleId} · ${finding.owasp} · Confiance ${CONFIDENCE_LABEL[finding.confidence]}`
                : ''}
            </div>
            <div style={{ fontSize: 12.5 }}>{finding.impact}</div>
          </div>

          <div>
            <div className="section-label">
              Comment cela est exploité en pratique
            </div>
            <div className="scenario-box">{finding.attackScenario}</div>
          </div>

          <div>
            <div className="section-label">Preuve observée</div>
            <pre className="code-snippet">{finding.evidence}</pre>
          </div>

          {proMode && finding.codeSnippet && (
            <div>
              <div className="section-label">
                Contexte code{finding.line ? ` (Ligne ${finding.line})` : ''}
              </div>
              <pre className="code-snippet">{finding.codeSnippet}</pre>
            </div>
          )}

          <div>
            <div className="section-label">Remédiation</div>
            <div style={{ fontSize: 12.5 }}>{finding.remediation}</div>
            {finding.codeExample && (
              <pre className="code-snippet" style={{ marginTop: 6 }}>
                {finding.codeExample}
              </pre>
            )}
          </div>

          {finding.verificationSteps && finding.verificationSteps.length > 0 && (
            <div>
              <div className="section-label">Vérifier sans risque</div>
              <ol className="verify-list">
                {finding.verificationSteps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          )}

          <div className="finding-footer">
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn sm primary"
                onClick={() => void copyPrompt()}
              >
                {copiedPrompt ? (
                  <>
                    <Check size={13} />
                    Instruction copiée
                  </>
                ) : (
                  <>
                    <Copy size={13} />
                    Copier l'instruction
                  </>
                )}
              </button>

              {finding.highlightTarget && (
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => void triggerHighlight()}
                  title="Surligner l'élément concerné directement sur la page"
                >
                  <Crosshair size={13} />
                  {highlightNote ?? 'Voir sur la page'}
                </button>
              )}
            </div>
            <button
              type="button"
              className="text-link"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 4,
                color: 'var(--ink-3)',
                fontWeight: 500,
              }}
              onClick={() => onIgnoreRule(finding.ruleId)}
            >
              <EyeOff size={12} />
              Ignorer
            </button>
          </div>
        </div>
      )}
    </article>
  );
}

export function App() {
  const searchParams = useMemo(
    () => new URLSearchParams(window.location.search),
    []
  );
  const modeParam = searchParams.get('mode');
  const isDevtoolsMode = modeParam === 'devtools';
  const explicitTabId = searchParams.get('tabId')
    ? Number(searchParams.get('tabId'))
    : undefined;
  const isFullMode = typeof explicitTabId === 'number';

  const [report, setReport] = useState<AuditReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [proMode, setProMode] = useState<boolean>(isDevtoolsMode);
  const [section, setSection] = useState<MainSection>('home');
  const [techTab, setTechTab] = useState<TechTab>('headers');
  const [activeFilter, setActiveFilter] = useState<FilterKey>('all');
  const [query, setQuery] = useState('');
  const [copiedAll, setCopiedAll] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);

  const exportRef = useRef<HTMLDivElement>(null);
  const [currentTabId, setCurrentTabId] = useState<number | undefined>(
    explicitTabId
  );

  const liveExchangesRef = useRef<NetworkExchangeSample[]>([]);
  const [liveNetCount, setLiveNetCount] = useState(0);

  useEffect(() => {
    document.body.className = isDevtoolsMode
      ? 'devtools-mode'
      : isFullMode
        ? 'full-mode'
        : 'popup-mode';
  }, [isDevtoolsMode, isFullMode]);

  // Close Export menu on outside click
  useEffect(() => {
    if (!exportOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (exportRef.current && !exportRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [exportOpen]);

  // Live DevTools Network capture
  useEffect(() => {
    if (!isDevtoolsMode || !chrome.devtools?.network?.onRequestFinished) return;

    const handler = (request: chrome.devtools.network.Request) => {
      const url = request.request?.url || '';
      if (!url.startsWith('http://') && !url.startsWith('https://')) return;

      const mime = (request.response?.content?.mimeType || '').toLowerCase();
      const resourceType = (
        request as unknown as { _resourceType?: string }
      )._resourceType;
      const isApiLike =
        resourceType === 'xhr' ||
        resourceType === 'fetch' ||
        mime.includes('json') ||
        url.includes('/api/') ||
        url.includes('graphql');

      if (!isApiLike) return;

      const reqHeaders = request.request?.headers ?? [];
      const hasAuthRequestHeader = reqHeaders.some((h) => {
        const n = h.name.toLowerCase();
        return n === 'authorization' || n === 'cookie' || n === 'x-api-key';
      });
      const respHeaders = request.response?.headers ?? [];
      const responseCacheControl =
        respHeaders.find((h) => h.name.toLowerCase() === 'cache-control')
          ?.value ?? '';

      request.getContent((content) => {
        const sample: NetworkExchangeSample = {
          id: `net-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          url,
          method: request.request?.method || 'GET',
          status: request.response?.status ?? 0,
          mimeType: mime,
          hasAuthRequestHeader,
          responseCacheControl,
          responseBodySample: (content || '').slice(0, 80_000),
          capturedAt: new Date().toISOString(),
        };
        const arr = liveExchangesRef.current;
        arr.push(sample);
        if (arr.length > 40) arr.shift();
        setLiveNetCount(arr.length);
      });
    };

    chrome.devtools.network.onRequestFinished.addListener(handler);
    return () => {
      chrome.devtools.network.onRequestFinished.removeListener(handler);
    };
  }, [isDevtoolsMode]);

  const resolveTargetTabId = useCallback(
    async (overrideTabId?: number) => {
      if (typeof overrideTabId === 'number') return overrideTabId;
      if (
        isDevtoolsMode &&
        typeof chrome.devtools?.inspectedWindow?.tabId === 'number'
      ) {
        return chrome.devtools.inspectedWindow.tabId;
      }
      const [active] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      return active?.id;
    },
    [isDevtoolsMode]
  );

  const executeScan = useCallback(
    async (targetTabId?: number) => {
      setLoading(true);
      setError(null);
      try {
        const tabId = await resolveTargetTabId(targetTabId);
        setCurrentTabId(tabId);

        const response = (await chrome.runtime.sendMessage({
          type: 'RUN_AUDIT',
          tabId,
          networkExchanges: liveExchangesRef.current,
        })) as { ok?: boolean; report?: AuditReport; error?: string };

        if (!response?.ok || !response.report) {
          throw new Error(response?.error || "Échec de l'analyse.");
        }
        setReport(response.report);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
      }
    },
    [resolveTargetTabId]
  );

  const reloadAndScan = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const tabId = await resolveTargetTabId(
        isDevtoolsMode ? undefined : currentTabId
      );
      if (typeof tabId !== 'number') {
        throw new Error('Aucun onglet actif trouvé.');
      }

      await new Promise<void>((resolve) => {
        const listener = (
          updatedTabId: number,
          changeInfo: chrome.tabs.TabChangeInfo
        ) => {
          if (updatedTabId === tabId && changeInfo.status === 'complete') {
            chrome.tabs.onUpdated.removeListener(listener);
            clearTimeout(fallbackTimer);
            setTimeout(resolve, 350);
          }
        };
        const fallbackTimer = setTimeout(() => {
          chrome.tabs.onUpdated.removeListener(listener);
          resolve();
        }, 4500);

        chrome.tabs.onUpdated.addListener(listener);
        void chrome.tabs.reload(tabId);
      });

      await executeScan(tabId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setLoading(false);
    }
  }, [currentTabId, executeScan, isDevtoolsMode, resolveTargetTabId]);

  const handleIgnoreRule = useCallback(
    async (ruleId: string) => {
      if (!report) return;
      try {
        const tabId = await resolveTargetTabId(
          isDevtoolsMode ? undefined : currentTabId
        );
        const res = (await chrome.runtime.sendMessage({
          type: 'TOGGLE_IGNORE_RULE',
          origin: report.origin,
          ruleId,
          ignore: true,
          tabId,
        })) as { ok?: boolean; report?: AuditReport };
        if (res?.ok && res.report) setReport(res.report);
      } catch {
        // Ignore
      }
    },
    [currentTabId, isDevtoolsMode, report, resolveTargetTabId]
  );

  const handleClearIgnored = useCallback(async () => {
    if (!report) return;
    try {
      const tabId = await resolveTargetTabId(
        isDevtoolsMode ? undefined : currentTabId
      );
      const res = (await chrome.runtime.sendMessage({
        type: 'CLEAR_IGNORED_RULES',
        origin: report.origin,
        tabId,
      })) as { ok?: boolean; report?: AuditReport };
      if (res?.ok && res.report) setReport(res.report);
    } catch {
      // Ignore
    }
  }, [currentTabId, isDevtoolsMode, report, resolveTargetTabId]);

  const handleHighlight = useCallback(
    async (target: HighlightTarget): Promise<number> => {
      try {
        const tabId = await resolveTargetTabId(
          isDevtoolsMode ? undefined : currentTabId
        );
        if (typeof tabId !== 'number') return 0;
        const res = (await chrome.tabs.sendMessage(tabId, {
          type: 'HIGHLIGHT_ELEMENTS',
          target,
        })) as { ok?: boolean; count?: number };
        return res?.ok ? (res.count ?? 0) : 0;
      } catch {
        return 0;
      }
    },
    [currentTabId, isDevtoolsMode, resolveTargetTabId]
  );

  useEffect(() => {
    void executeScan(explicitTabId);
  }, [executeScan, explicitTabId]);

  const tileStats = useMemo(() => {
    const map = new Map<
      DiagnosticTile['id'],
      { total: number; criticalOrHigh: number }
    >();
    for (const t of DIAGNOSTIC_TILES) {
      map.set(t.id, { total: 0, criticalOrHigh: 0 });
    }
    if (!report) return map;

    for (const f of report.findings) {
      const tile = DIAGNOSTIC_TILES.find((t) =>
        t.categories.includes(f.category)
      );
      if (!tile) continue;
      const entry = map.get(tile.id)!;
      entry.total++;
      if (f.severity === 'critical' || f.severity === 'high') {
        entry.criticalOrHigh++;
      }
    }
    return map;
  }, [report]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const activeTile = DIAGNOSTIC_TILES.find((t) => t.id === activeFilter);
    const q = query.trim().toLowerCase();

    return report.findings.filter((f) => {
      if (
        activeFilter === 'priority' &&
        f.severity !== 'critical' &&
        f.severity !== 'high'
      ) {
        return false;
      }
      if (activeTile && !activeTile.categories.includes(f.category)) {
        return false;
      }
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.summary.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        (f.codeSnippet ?? '').toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.cwe.toLowerCase().includes(q)
      );
    });
  }, [report, activeFilter, query]);

  const copyAllPrompt = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(reportToSuperPrompt(report));
      setCopiedAll(true);
      setExportOpen(false);
      setTimeout(() => setCopiedAll(false), 2000);
    } catch {
      // Ignore
    }
  };

  const openFullView = () => {
    if (typeof currentTabId !== 'number') return;
    const url = chrome.runtime.getURL(`popup.html?tabId=${currentTabId}`);
    void chrome.tabs.create({ url });
  };

  const verdict = report ? getHeroVerdict(report) : null;
  const actionableCount = report
    ? report.findings.filter((f) => f.severity !== 'info').length
    : 0;
  const priorityCount = report
    ? report.score.counts.critical + report.score.counts.high
    : 0;

  return (
    <div>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <BrandMark />
            <span>VibeSec</span>
          </div>

          {report && <span className="host-label">{report.hostname}</span>}

          <div className="topbar-actions">
            {isDevtoolsMode && (
              <span
                className="state-pill sp-neutral"
                style={{ gap: 4, fontSize: 11 }}
                title="Requêtes API observées dans DevTools"
              >
                <Activity size={11} />
                {liveNetCount}
              </span>
            )}

            <div className="seg" role="group" aria-label="Mode d'affichage">
              <button
                type="button"
                className={!proMode ? 'active' : ''}
                onClick={() => setProMode(false)}
              >
                Clair
              </button>
              <button
                type="button"
                className={proMode ? 'active' : ''}
                onClick={() => setProMode(true)}
              >
                Pro
              </button>
            </div>

            <button
              type="button"
              className="btn icon-only"
              onClick={() =>
                void executeScan(isDevtoolsMode ? undefined : currentTabId)
              }
              disabled={loading}
              title="Relancer l'analyse"
              aria-label="Relancer l'analyse"
            >
              <RefreshCw size={14} className={loading ? 'spin' : ''} />
            </button>

            {!isFullMode &&
              !isDevtoolsMode &&
              typeof currentTabId === 'number' && (
                <button
                  type="button"
                  className="btn icon-only"
                  onClick={openFullView}
                  title="Ouvrir en grand écran"
                  aria-label="Ouvrir en grand écran"
                >
                  <ExternalLink size={14} />
                </button>
              )}
          </div>
        </div>
      </header>

      <main className="main">
        {loading && !report && (
          <div className="empty-card">
            <RefreshCw
              size={22}
              className="spin"
              style={{ color: 'var(--brand)', marginBottom: 8 }}
            />
            <div style={{ fontWeight: 600, color: 'var(--ink)' }}>
              Audit de sécurité en cours…
            </div>
          </div>
        )}

        {error && (
          <div className="error-card">
            <AlertTriangle size={20} style={{ marginBottom: 6 }} />
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              Analyse indisponible sur cet onglet
            </div>
            <div style={{ fontSize: 12 }}>{error}</div>
          </div>
        )}

        {report && verdict && (
          <>
            <div className="nav-strip">
              <div className="seg" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={section === 'home'}
                  className={section === 'home' ? 'active' : ''}
                  onClick={() => setSection('home')}
                >
                  Aperçu
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={section === 'findings'}
                  className={section === 'findings' ? 'active' : ''}
                  onClick={() => setSection('findings')}
                >
                  Failles ({report.findings.length})
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={section === 'tech'}
                  className={section === 'tech' ? 'active' : ''}
                  onClick={() => setSection('tech')}
                >
                  Technique
                </button>
              </div>

              <div className="export-wrap" ref={exportRef}>
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => setExportOpen((v) => !v)}
                  aria-expanded={exportOpen}
                >
                  <Download size={12} />
                  Exporter
                  <ChevronDown size={12} />
                </button>

                {exportOpen && (
                  <div className="export-menu" role="menu">
                    <button
                      type="button"
                      className="export-item"
                      onClick={() => void copyAllPrompt()}
                    >
                      Prompt de correction
                      <span>Copier</span>
                    </button>
                    <button
                      type="button"
                      className="export-item"
                      onClick={() => {
                        downloadTextFile(
                          `vibesec-${report.hostname}.md`,
                          reportToMarkdown(report),
                          'text/markdown;charset=utf-8'
                        );
                        setExportOpen(false);
                      }}
                    >
                      Rapport Markdown
                      <span>.md</span>
                    </button>
                    <button
                      type="button"
                      className="export-item"
                      onClick={() => {
                        downloadTextFile(
                          `vibesec-${report.hostname}.sarif.json`,
                          reportToSarif(report),
                          'application/sarif+json;charset=utf-8'
                        );
                        setExportOpen(false);
                      }}
                    >
                      Rapport SARIF 2.1
                      <span>.sarif</span>
                    </button>
                    <button
                      type="button"
                      className="export-item"
                      onClick={() => {
                        downloadTextFile(
                          `vibesec-${report.hostname}.json`,
                          JSON.stringify(report, null, 2),
                          'application/json;charset=utf-8'
                        );
                        setExportOpen(false);
                      }}
                    >
                      Données complètes
                      <span>.json</span>
                    </button>
                  </div>
                )}
              </div>
            </div>

            {section === 'home' && (
              <>
                <section className="card hero">
                  <ScoreRing
                    score={report.score.score}
                    grade={report.score.grade}
                  />
                  <div>
                    <div className="hero-title">{verdict.title}</div>
                    <div className="hero-sub">{verdict.desc}</div>
                    <div className="hero-cta-row">
                      {!report.stats.headersCaptured ? (
                        <button
                          type="button"
                          className="btn sm primary"
                          onClick={() => void reloadAndScan()}
                          disabled={loading}
                        >
                          <RefreshCw size={12} className={loading ? 'spin' : ''} />
                          Recharger & lire les en-têtes
                        </button>
                      ) : actionableCount > 0 ? (
                        <button
                          type="button"
                          className="btn sm primary"
                          onClick={() => void copyAllPrompt()}
                        >
                          {copiedAll ? (
                            <>
                              <Check size={12} />
                              Plan de correction copié
                            </>
                          ) : (
                            <>
                              <Copy size={12} />
                              Copier tout le plan de correction
                            </>
                          )}
                        </button>
                      ) : null}

                      <button
                        type="button"
                        className="text-link"
                        onClick={() => {
                          setActiveFilter('all');
                          setSection('findings');
                        }}
                      >
                        Explorer ({report.findings.length}) →
                      </button>
                    </div>
                  </div>
                </section>

                <section className="tiles-grid" aria-label="Domaines audités">
                  {DIAGNOSTIC_TILES.map((tile) => {
                    const st = tileStats.get(tile.id) ?? {
                      total: 0,
                      criticalOrHigh: 0,
                    };
                    const Icon = tile.icon;
                    const tileClass =
                      st.criticalOrHigh > 0
                        ? 'is-alert'
                        : st.total === 0
                          ? 'is-ok'
                          : '';

                    return (
                      <button
                        key={tile.id}
                        type="button"
                        className={`tile ${tileClass}`}
                        onClick={() => {
                          setActiveFilter(tile.id);
                          setSection('findings');
                        }}
                      >
                        <div className="tile-left">
                          <span className="tile-icon">
                            <Icon size={15} />
                          </span>
                          <span className="tile-name">{tile.title}</span>
                        </div>
                        <span
                          className={`tile-status ${
                            st.criticalOrHigh > 0
                              ? 'is-alert'
                              : st.total === 0
                                ? 'is-ok'
                                : ''
                          }`}
                        >
                          {st.total === 0 ? (
                            <Check size={14} strokeWidth={2.5} />
                          ) : (
                            <>
                              <span
                                className={`dot ${
                                  st.criticalOrHigh > 0
                                    ? 'dot-critical'
                                    : 'dot-medium'
                                }`}
                              />
                              {st.total}
                            </>
                          )}
                        </span>
                      </button>
                    );
                  })}
                </section>

                {(report.diff || report.ignoredCount > 0 || proMode) && (
                  <div className="quiet-meta">
                    {report.diff && (
                      <span>
                        <b
                          style={{
                            color:
                              report.diff.scoreDelta >= 0
                                ? 'var(--ok)'
                                : 'var(--crit)',
                          }}
                        >
                          {report.diff.scoreDelta >= 0 ? '+' : ''}
                          {report.diff.scoreDelta} pts
                        </b>{' '}
                        (+{report.diff.newCount} nouv. · -
                        {report.diff.resolvedCount} corr.)
                      </span>
                    )}
                    {report.ignoredCount > 0 && (
                      <span>
                        {report.ignoredCount} ignorée(s) ·{' '}
                        <button
                          type="button"
                          className="text-link"
                          style={{ fontSize: 11.5 }}
                          onClick={() => void handleClearIgnored()}
                        >
                          Réafficher
                        </button>
                      </span>
                    )}
                    {proMode && (
                      <span>
                        {report.stats.scriptsScanned} scripts ·{' '}
                        {report.discoveredEndpoints.length} endpoints ·{' '}
                        {report.durationMs} ms
                      </span>
                    )}
                  </div>
                )}
              </>
            )}

            {section === 'findings' && (
              <>
                <div className="search-field">
                  <Search size={14} />
                  <input
                    type="search"
                    placeholder="Rechercher par nom, clé, CWE ou fichier…"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                </div>

                <div className="chips-row">
                  <button
                    type="button"
                    className={`chip ${activeFilter === 'all' ? 'active' : ''}`}
                    onClick={() => setActiveFilter('all')}
                  >
                    Tout ({report.findings.length})
                  </button>
                  {priorityCount > 0 && (
                    <button
                      type="button"
                      className={`chip ${activeFilter === 'priority' ? 'active' : ''}`}
                      onClick={() => setActiveFilter('priority')}
                    >
                      Prioritaires ({priorityCount})
                    </button>
                  )}
                  {DIAGNOSTIC_TILES.map((t) => {
                    const count = tileStats.get(t.id)?.total ?? 0;
                    if (count === 0 && activeFilter !== t.id) return null;
                    return (
                      <button
                        key={t.id}
                        type="button"
                        className={`chip ${activeFilter === t.id ? 'active' : ''}`}
                        onClick={() => setActiveFilter(t.id)}
                      >
                        {t.title} ({count})
                      </button>
                    );
                  })}
                </div>

                {filteredFindings.length === 0 ? (
                  <div className="empty-card">
                    <ShieldCheck
                      size={24}
                      color="#059669"
                      style={{ marginBottom: 6 }}
                    />
                    <div style={{ fontWeight: 600, color: 'var(--ink)' }}>
                      Aucune faille dans cette vue
                    </div>
                  </div>
                ) : (
                  <div className="findings-stack">
                    {filteredFindings.map((f, idx) => (
                      <FindingRow
                        key={f.id}
                        finding={f}
                        proMode={proMode}
                        defaultExpanded={idx === 0 && f.severity === 'critical'}
                        onIgnoreRule={(rid) => void handleIgnoreRule(rid)}
                        onHighlight={handleHighlight}
                      />
                    ))}
                  </div>
                )}
              </>
            )}

            {section === 'tech' && (
              <>
                <div className="seg" style={{ alignSelf: 'flex-start' }}>
                  <button
                    type="button"
                    className={techTab === 'headers' ? 'active' : ''}
                    onClick={() => setTechTab('headers')}
                  >
                    En-têtes & CSP ({report.headers.length})
                  </button>
                  <button
                    type="button"
                    className={techTab === 'cookies' ? 'active' : ''}
                    onClick={() => setTechTab('cookies')}
                  >
                    Cookies & Stockage (
                    {report.cookies.length +
                      report.snapshotSummary.storageKeys.length}
                    )
                  </button>
                  <button
                    type="button"
                    className={techTab === 'surface' ? 'active' : ''}
                    onClick={() => setTechTab('surface')}
                  >
                    API & Libs ({report.discoveredEndpoints.length})
                  </button>
                </div>

                {techTab === 'headers' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {report.cspBreakdown.length > 0 && (
                      <div className="table-wrap">
                        <table className="table">
                          <thead>
                            <tr>
                              <th style={{ width: '28%' }}>Directive CSP</th>
                              <th style={{ width: '16%' }}>Statut</th>
                              <th>Détail</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.cspBreakdown.map((d, i) => (
                              <tr key={`${d.directive}-${i}`}>
                                <td style={{ fontWeight: 600 }}>
                                  {d.directive}
                                </td>
                                <td>
                                  <span
                                    className={`state-pill ${
                                      d.status === 'good'
                                        ? 'sp-ok'
                                        : d.status === 'warn'
                                          ? 'sp-warn'
                                          : 'sp-bad'
                                    }`}
                                  >
                                    {d.status === 'good'
                                      ? 'OK'
                                      : d.status === 'warn'
                                        ? 'Faible'
                                        : 'Risqué'}
                                  </span>
                                </td>
                                <td>
                                  <div>{d.note}</div>
                                  <div
                                    style={{
                                      fontSize: 11,
                                      color: 'var(--ink-3)',
                                      marginTop: 2,
                                    }}
                                  >
                                    {d.values.join(' ')}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    <div className="table-wrap">
                      {report.headers.length === 0 ? (
                        <div className="empty-card" style={{ border: 0, boxShadow: 'none' }}>
                          <div style={{ marginBottom: 10 }}>
                            En-têtes HTTP non encore capturés pour cet onglet.
                          </div>
                          <button
                            type="button"
                            className="btn sm primary"
                            onClick={() => void reloadAndScan()}
                            disabled={loading}
                          >
                            <RefreshCw size={12} />
                            Recharger & Analyser
                          </button>
                        </div>
                      ) : (
                        <table className="table">
                          <thead>
                            <tr>
                              <th style={{ width: '34%' }}>En-tête</th>
                              <th>Valeur</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.headers.map((h, i) => (
                              <tr key={`${h.name}-${i}`}>
                                <td style={{ fontWeight: 600 }}>{h.name}</td>
                                <td style={{ color: 'var(--ink-2)' }}>{h.value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </div>
                )}

                {techTab === 'cookies' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <div className="table-wrap">
                      {report.cookies.length === 0 ? (
                        <div className="empty-card" style={{ border: 0, boxShadow: 'none' }}>
                          Aucun cookie sur cette URL.
                        </div>
                      ) : (
                        <table className="table">
                          <thead>
                            <tr>
                              <th>Cookie</th>
                              <th>Flags</th>
                              <th>SameSite</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.cookies.map((c, i) => (
                              <tr key={`${c.name}-${i}`}>
                                <td>
                                  <div style={{ fontWeight: 600 }}>{c.name}</div>
                                  <div style={{ fontSize: 11, color: 'var(--ink-3)' }}>
                                    {c.domain} · {c.valuePreview}
                                  </div>
                                </td>
                                <td>
                                  <span
                                    className={`state-pill ${c.httpOnly ? 'sp-ok' : 'sp-bad'}`}
                                    style={{ marginRight: 4 }}
                                  >
                                    {c.httpOnly ? 'HttpOnly' : 'No HttpOnly'}
                                  </span>
                                  <span
                                    className={`state-pill ${c.secure ? 'sp-ok' : 'sp-warn'}`}
                                  >
                                    {c.secure ? 'Secure' : 'No Secure'}
                                  </span>
                                </td>
                                <td>{c.sameSite}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>

                    {report.snapshotSummary.storageKeys.length > 0 && (
                      <div className="table-wrap">
                        <table className="table">
                          <thead>
                            <tr>
                              <th>Stockage</th>
                              <th>Clé</th>
                              <th>Taille</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.snapshotSummary.storageKeys.map((k, i) => (
                              <tr key={`${k.storageType}-${k.key}-${i}`}>
                                <td>{k.storageType}</td>
                                <td style={{ fontWeight: 600 }}>{k.key}</td>
                                <td>{k.size} B</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}

                {techTab === 'surface' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <div className="table-wrap">
                      {report.detectedLibraries.length === 0 ? (
                        <div className="empty-card" style={{ border: 0, boxShadow: 'none' }}>
                          Aucune librairie JS avec version explicite détectée.
                        </div>
                      ) : (
                        <table className="table">
                          <thead>
                            <tr>
                              <th>Librairie</th>
                              <th>Version</th>
                              <th>Statut</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.detectedLibraries.map((lib, i) => (
                              <tr key={`${lib.name}-${i}`}>
                                <td style={{ fontWeight: 600 }}>{lib.name}</td>
                                <td>{lib.version ?? '—'}</td>
                                <td>
                                  {lib.vulnerable ? (
                                    <span className="state-pill sp-bad">
                                      {lib.cve}
                                    </span>
                                  ) : (
                                    <span className="state-pill sp-ok">OK</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>

                    <div className="table-wrap">
                      {report.discoveredEndpoints.length === 0 ? (
                        <div className="empty-card" style={{ border: 0, boxShadow: 'none' }}>
                          Aucun endpoint API/GraphQL/WebSocket détecté dans les
                          scripts.
                        </div>
                      ) : (
                        <table className="table">
                          <thead>
                            <tr>
                              <th style={{ width: '18%' }}>Type</th>
                              <th>Endpoint</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.discoveredEndpoints.map((ep, i) => (
                              <tr key={`${ep.endpoint}-${i}`}>
                                <td>
                                  <span className="state-pill sp-neutral">
                                    {ep.kind}
                                  </span>
                                </td>
                                <td>
                                  <div style={{ fontWeight: 600 }}>{ep.endpoint}</div>
                                  <div style={{ fontSize: 11, color: 'var(--ink-3)' }}>
                                    {ep.source}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>

                    <div className="table-wrap">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>
                              Scripts ({report.snapshotSummary.scripts.length})
                            </th>
                            <th>Source</th>
                            <th>Taille</th>
                            <th>Map</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.snapshotSummary.scripts.map((s, i) => (
                            <tr key={i}>
                              <td>{s.src || `Script inline #${i + 1}`}</td>
                              <td>
                                <span className="state-pill sp-neutral">
                                  {s.discoverySource}
                                </span>
                              </td>
                              <td>
                                {s.byteLength > 0
                                  ? `${(s.byteLength / 1024).toFixed(1)} KB`
                                  : '—'}
                              </td>
                              <td>
                                {s.sourceMapExposed ? (
                                  <span className="state-pill sp-bad">
                                    Exposée
                                  </span>
                                ) : s.sourceMapUrl ? (
                                  'Déclarée'
                                ) : (
                                  'Non'
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </main>
    </div>
  );
}

export default App;
