import type {
  AuditReport,
  Category,
  CookieSnapshot,
  Finding,
  NetworkExchangeSample,
  PageSnapshot,
  ScanDiff,
  ScoreBreakdown,
  Severity,
  TabNetworkCapture,
} from '../types/audit';
import { scanBaasAuthAndSw } from './baasAndSwScanner';
import { scanCookiesAndStorage } from './cookiesScanner';
import {
  extractDiscoveredEndpoints,
  scanDomAndClient,
} from './domAndClientScanner';
import { scanHeaders } from './headersScanner';
import { scanLibraries } from './librariesScanner';
import { scanNetworkExchanges } from './networkBodyScanner';
import { scanSecrets } from './secretsScanner';
import { getVerificationSteps } from './verificationGuide';

export interface PreviousScanRecord {
  score: number;
  scannedAt: string;
  findingFingerprints: string[];
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 25,
  high: 14,
  medium: 7,
  low: 3,
  info: 0,
};

export function findingFingerprint(f: Finding): string {
  return `${f.ruleId}::${f.location ?? ''}::${f.title}`;
}

export function computeScore(findings: Finding[]): ScoreBreakdown {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  const byCategory: Record<Category, number> = {
    secrets: 0,
    headers: 0,
    cookies_storage: 0,
    dom_xss: 0,
    transport_cors: 0,
    config_leaks: 0,
    supply_chain: 0,
    api_runtime: 0,
  };

  let penalty = 0;
  for (const f of findings) {
    counts[f.severity]++;
    byCategory[f.category]++;
    penalty += SEVERITY_PENALTY[f.severity];
  }

  let score = Math.max(0, 100 - penalty);
  if (counts.critical > 0 && score > 45) {
    score = 45;
  } else if (counts.high > 0 && score > 75) {
    score = 75;
  }

  let grade: ScoreBreakdown['grade'] = 'F';
  if (score >= 95 && counts.critical === 0 && counts.high === 0) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';

  return { score, grade, counts, byCategory };
}

function isLocalhostHost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname.endsWith('.local')
  );
}

export function runAudit(
  snapshot: PageSnapshot,
  networkCapture: TabNetworkCapture | null,
  cookies: CookieSnapshot[],
  durationMs = 0,
  networkExchanges: NetworkExchangeSample[] = [],
  previousScan: PreviousScanRecord | null = null,
  ignoredRuleIds: string[] = []
): AuditReport {
  const headers = networkCapture?.headers ?? [];
  const corsObservations = networkCapture?.corsObservations ?? [];
  const isLocal = isLocalhostHost(snapshot.hostname);

  const headerAudit = scanHeaders(snapshot, headers, corsObservations);
  const libraryAudit = scanLibraries(snapshot);
  const discoveredEndpoints = extractDiscoveredEndpoints(snapshot);
  const runtimeApiFindings = scanNetworkExchanges(networkExchanges, isLocal);

  const rawFindings: Finding[] = [
    ...scanSecrets(snapshot),
    ...headerAudit.findings,
    ...scanCookiesAndStorage(snapshot, cookies),
    ...scanDomAndClient(snapshot),
    ...libraryAudit.findings,
    ...runtimeApiFindings,
    ...scanBaasAuthAndSw(snapshot, cookies),
  ];

  const ignoredSet = new Set(ignoredRuleIds);
  const allFindings = rawFindings
    .filter((f) => !ignoredSet.has(f.ruleId))
    .map((f) => ({
      ...f,
      verificationSteps: f.verificationSteps ?? getVerificationSteps(f),
    }));
  const ignoredCount = rawFindings.length - allFindings.length;

  allFindings.sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );

  const score = computeScore(allFindings);

  let diff: ScanDiff | null = null;
  if (previousScan) {
    const prevSet = new Set(previousScan.findingFingerprints);
    const currSet = new Set(allFindings.map(findingFingerprint));
    let newCount = 0;
    for (const f of allFindings) {
      if (!prevSet.has(findingFingerprint(f))) {
        f.isNewSinceLastScan = true;
        newCount++;
      }
    }
    let resolvedCount = 0;
    for (const oldFp of prevSet) {
      if (!currSet.has(oldFp)) resolvedCount++;
    }
    diff = {
      previousScore: previousScan.score,
      scoreDelta: score.score - previousScan.score,
      previousScannedAt: previousScan.scannedAt,
      newCount,
      resolvedCount,
    };
  }

  const totalBytesAnalyzed =
    snapshot.htmlSample.length +
    snapshot.scripts.reduce(
      (acc, s) =>
        acc +
        s.contentSample.length +
        (s.sourceMapVerified?.contentSample.length ?? 0),
      0
    );

  return {
    id: `audit-${Date.now()}`,
    url: snapshot.url,
    origin: snapshot.origin,
    hostname: snapshot.hostname,
    protocol: snapshot.protocol,
    title: snapshot.title,
    scannedAt: new Date().toISOString(),
    durationMs,
    collectDurationMs: snapshot.collectDurationMs,
    score,
    diff,
    findings: allFindings,
    ignoredRuleIds,
    ignoredCount,
    headers,
    cspBreakdown: headerAudit.cspBreakdown,
    cookies,
    detectedLibraries: libraryAudit.libraries,
    discoveredEndpoints,
    thirdPartyOrigins: snapshot.thirdPartyOrigins,
    stats: {
      scriptsScanned: snapshot.scripts.length,
      inlineScripts: snapshot.scripts.filter((s) => s.inline).length,
      externalScripts: snapshot.scripts.filter((s) => !s.inline).length,
      lazyChunksScanned: snapshot.scripts.filter(
        (s) => s.discoverySource !== 'dom'
      ).length,
      sourceMapsVerified: snapshot.scripts.filter(
        (s) => s.sourceMapVerified?.hasSourcesContent
      ).length,
      totalBytesAnalyzed,
      formsCount: snapshot.forms.length,
      storageKeysCount: snapshot.storageEntries.length,
      iframesCount: snapshot.iframes.length,
      corsObservedCount: corsObservations.length,
      networkExchangesAnalyzed: networkExchanges.length,
      headersCaptured: headers.length > 0,
    },
    snapshotSummary: {
      scripts: snapshot.scripts.map((s) => ({
        src: s.src,
        inline: s.inline,
        discoverySource: s.discoverySource,
        hasIntegrity: s.hasIntegrity,
        sourceMapUrl: s.sourceMapUrl,
        sourceMapExposed: Boolean(s.sourceMapVerified?.hasSourcesContent),
        byteLength: s.byteLength,
      })),
      storageKeys: snapshot.storageEntries.map((e) => ({
        storageType: e.storageType,
        key: e.key,
        size: e.size,
      })),
      forms: snapshot.forms,
      corsObservations,
    },
  };
}
