export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Confidence = 'high' | 'medium' | 'low';

export type Category =
  | 'secrets'
  | 'headers'
  | 'cookies_storage'
  | 'dom_xss'
  | 'transport_cors'
  | 'config_leaks'
  | 'supply_chain'
  | 'api_runtime';

export type HighlightTarget =
  | 'insecure-forms'
  | 'csrf-forms'
  | 'tabnabbing'
  | 'unsandboxed-iframes'
  | 'mixed-content';

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  owasp: string;
  summary: string;
  impact: string;
  attackScenario: string;
  evidence: string;
  location?: string;
  line?: number;
  column?: number;
  codeSnippet?: string;
  remediation: string;
  verificationSteps?: string[];
  highlightTarget?: HighlightTarget;
  codeExample?: string;
  aiPrompt: string;
  isNewSinceLastScan?: boolean;
}

export interface CapturedHeader {
  name: string;
  value: string;
}

export interface SubResourceCorsInfo {
  url: string;
  allowOrigin?: string;
  allowCredentials?: string;
  allowMethods?: string;
  statusCode?: number;
}

export interface CspDirectiveAudit {
  directive: string;
  values: string[];
  status: 'good' | 'warn' | 'bad';
  note: string;
}

export interface DetectedLibrary {
  name: string;
  version: string | null;
  source: string;
  vulnerable: boolean;
  advisory?: string;
  cve?: string;
  recommendedVersion?: string;
}

export interface DiscoveredEndpoint {
  endpoint: string;
  kind: 'api' | 'graphql' | 'websocket' | 'docs' | 'internal';
  source: string;
}

export interface CookieSnapshot {
  name: string;
  domain: string;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string;
  expirationDate?: number;
  session: boolean;
  valuePreview: string;
  valueLength: number;
}

export interface StorageEntry {
  storageType: 'localStorage' | 'sessionStorage';
  key: string;
  valuePreview: string;
  rawValue: string;
  size: number;
}

export interface ScriptAsset {
  src: string | null;
  inline: boolean;
  discoverySource: 'dom' | 'modulepreload' | 'performance';
  hasIntegrity: boolean;
  isHttps: boolean;
  isCrossOrigin: boolean;
  sourceMapUrl: string | null;
  sourceMapVerified?: {
    accessible: boolean;
    hasSourcesContent: boolean;
    sourcesCount: number;
    sourcesPreview: string[];
    contentSample: string;
  };
  contentSample: string;
  byteLength: number;
}

export interface FormSnapshot {
  action: string;
  method: string;
  hasPasswordField: boolean;
  hasHiddenTokenField: boolean;
  autocompleteOffOnSensitive: boolean;
  isInsecureHttpAction: boolean;
  selector: string;
}

export interface LinkIssue {
  href: string;
  text: string;
  rel: string;
}

export interface IframeSnapshot {
  src: string;
  hasSandbox: boolean;
  sandboxValue: string;
  isHttp: boolean;
}

export interface MixedContentAsset {
  tag: string;
  url: string;
}

export interface NetworkExchangeSample {
  id: string;
  url: string;
  method: string;
  status: number;
  mimeType: string;
  hasAuthRequestHeader: boolean;
  responseCacheControl: string;
  responseBodySample: string;
  capturedAt: string;
}

export interface ServiceWorkerSample {
  scriptUrl: string;
  scope: string;
  contentSample: string;
}

export interface PageSnapshot {
  url: string;
  origin: string;
  protocol: string;
  hostname: string;
  title: string;
  htmlLength: number;
  htmlSample: string;
  htmlComments: string[];
  metaTags: Array<{ name: string; content: string }>;
  scripts: ScriptAsset[];
  stylesheetsWithoutSri: string[];
  forms: FormSnapshot[];
  unsafeTargetBlankLinks: LinkIssue[];
  iframes: IframeSnapshot[];
  mixedContent: MixedContentAsset[];
  storageEntries: StorageEntry[];
  documentCookieNames: string[];
  thirdPartyOrigins: string[];
  serviceWorkers: ServiceWorkerSample[];
  globalHints: {
    hasNextData: boolean;
    nextDataSample: string | null;
    hasNuxtData: boolean;
    nuxtDataSample: string | null;
    hasReactDevtoolsHook: boolean;
    hasVueDevtools: boolean;
    exposedEnvObjects: Array<{ name: string; preview: string }>;
  };
  collectedAt: string;
  collectDurationMs: number;
}

export interface TabNetworkCapture {
  mainUrl: string;
  statusCode: number;
  headers: CapturedHeader[];
  setCookieHeaders: string[];
  corsObservations: SubResourceCorsInfo[];
  capturedAt: string;
}

export interface ScoreBreakdown {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  counts: Record<Severity, number>;
  byCategory: Record<Category, number>;
}

export interface ScanDiff {
  previousScore: number;
  scoreDelta: number;
  previousScannedAt: string;
  newCount: number;
  resolvedCount: number;
}

export interface AuditReport {
  id: string;
  url: string;
  origin: string;
  hostname: string;
  protocol: string;
  title: string;
  scannedAt: string;
  durationMs: number;
  collectDurationMs: number;
  score: ScoreBreakdown;
  diff: ScanDiff | null;
  findings: Finding[];
  ignoredRuleIds: string[];
  ignoredCount: number;
  headers: CapturedHeader[];
  cspBreakdown: CspDirectiveAudit[];
  cookies: CookieSnapshot[];
  detectedLibraries: DetectedLibrary[];
  discoveredEndpoints: DiscoveredEndpoint[];
  thirdPartyOrigins: string[];
  stats: {
    scriptsScanned: number;
    inlineScripts: number;
    externalScripts: number;
    lazyChunksScanned: number;
    sourceMapsVerified: number;
    totalBytesAnalyzed: number;
    formsCount: number;
    storageKeysCount: number;
    iframesCount: number;
    corsObservedCount: number;
    networkExchangesAnalyzed: number;
    headersCaptured: boolean;
  };
  snapshotSummary: {
    scripts: Array<{
      src: string | null;
      inline: boolean;
      discoverySource: 'dom' | 'modulepreload' | 'performance';
      hasIntegrity: boolean;
      sourceMapUrl: string | null;
      sourceMapExposed: boolean;
      byteLength: number;
    }>;
    storageKeys: Array<{ storageType: string; key: string; size: number }>;
    forms: FormSnapshot[];
    corsObservations: SubResourceCorsInfo[];
  };
}

export type RuntimeMessage =
  | { type: 'COLLECT_SNAPSHOT' }
  | {
      type: 'RUN_AUDIT';
      tabId?: number;
      networkExchanges?: NetworkExchangeSample[];
    }
  | { type: 'GET_LAST_REPORT'; tabId?: number }
  | { type: 'TOGGLE_IGNORE_RULE'; origin: string; ruleId: string; ignore: boolean; tabId?: number }
  | { type: 'CLEAR_IGNORED_RULES'; origin: string; tabId?: number }
  | { type: 'HIGHLIGHT_ELEMENTS'; target: HighlightTarget };
