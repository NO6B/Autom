import type { DetectedLibrary, Finding, PageSnapshot } from '../types/audit';

interface LibraryRule {
  name: string;
  urlPattern: RegExp;
  bannerPattern: RegExp;
  minSafeVersion: string;
  cve: string;
  advisory: string;
  severity: 'high' | 'medium' | 'low';
}

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

const LIBRARY_RULES: LibraryRule[] = [
  {
    name: 'jQuery',
    urlPattern: /jquery[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /jQuery\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '3.5.0',
    cve: 'CVE-2020-11022 / CVE-2020-11023',
    advisory:
      'Les versions < 3.5.0 sont vulnérables à des attaques XSS via `.html()` / `jQuery.htmlPrefilter`.',
    severity: 'medium',
  },
  {
    name: 'Lodash',
    urlPattern: /lodash(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /lodash\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '4.17.21',
    cve: 'CVE-2021-23337 / CVE-2020-8203',
    advisory:
      'Les versions < 4.17.21 contiennent des failles de Prototype Pollution (`merge`, `zipObjectDeep`) et Command Injection dans `template`.',
    severity: 'high',
  },
  {
    name: 'AngularJS (1.x)',
    urlPattern: /angular(?:\.min)?[.-](1\.\d+\.\d+)/i,
    bannerPattern: /AngularJS\s+v?(1\.\d+\.\d+)/i,
    minSafeVersion: '99.0.0', // EOL
    cve: 'EOL (End-of-Life)',
    advisory:
      'AngularJS 1.x n’est plus maintenu depuis décembre 2021 et souffre de multiples vulnérabilités XSS/Sandbox bypass non corrigées.',
    severity: 'high',
  },
  {
    name: 'Handlebars',
    urlPattern: /handlebars(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /handlebars\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '4.7.7',
    cve: 'CVE-2021-23369 / CVE-2019-19919',
    advisory:
      'Les versions < 4.7.7 sont exposées à des failles de Prototype Pollution / exécution de code de template.',
    severity: 'high',
  },
  {
    name: 'DOMPurify',
    urlPattern: /dompurify[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /DOMPurify\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '3.1.2',
    cve: 'CVE-2024-45801 / CVE-2024-47875',
    advisory:
      'Les versions < 3.1.2 (et 2.x < 2.5.4) contiennent des failles de mutation XSS (mXSS) / Prototype Pollution.',
    severity: 'medium',
  },
  {
    name: 'Marked',
    urlPattern: /marked[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /marked\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '4.0.10',
    cve: 'CVE-2022-21680',
    advisory:
      'Les versions < 4.0.10 souffrent de ReDoS et d’historique XSS selon la configuration.',
    severity: 'medium',
  },
  {
    name: 'Axios',
    urlPattern: /axios[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /axios\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '1.6.0',
    cve: 'CVE-2023-45857',
    advisory:
      'Les versions < 1.6.0 pouvaient exposer le cookie XSRF-TOKEN à des hôtes tiers (fuite CSRF).',
    severity: 'medium',
  },
  {
    name: 'Moment.js',
    urlPattern: /moment(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /moment\.js[\s\S]{0,40}?version\s*:\s*['"]?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '2.29.4',
    cve: 'CVE-2022-31129',
    advisory:
      'Les versions < 2.29.4 ont une faille ReDoS (Denial of Service par expression régulière).',
    severity: 'low',
  },
  {
    name: 'Bootstrap',
    urlPattern: /bootstrap(?:\.bundle)?(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /Bootstrap\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: '4.3.1',
    cve: 'CVE-2019-8331',
    advisory:
      'Les versions < 4.3.1 (et 3.x) ont des failles XSS dans les composants Tooltip / Popover `data-template`.',
    severity: 'medium',
  },
];

export function scanLibraries(snapshot: PageSnapshot): {
  libraries: DetectedLibrary[];
  findings: Finding[];
} {
  const libraries = new Map<string, DetectedLibrary>();
  const findings: Finding[] = [];

  for (let i = 0; i < snapshot.scripts.length; i++) {
    const script = snapshot.scripts[i];
    const sourceLabel = script.src || `Script inline #${i + 1}`;
    const banner = script.contentSample.slice(0, 4000);

    for (const rule of LIBRARY_RULES) {
      let version: string | null = null;
      if (script.src) {
        const urlMatch = script.src.match(rule.urlPattern);
        if (urlMatch) version = urlMatch[1];
      }
      if (!version && banner) {
        const bannerMatch = banner.match(rule.bannerPattern);
        if (bannerMatch) version = bannerMatch[1];
      }

      if (!version) continue;

      const vulnerable = compareSemver(version, rule.minSafeVersion) < 0;
      const key = `${rule.name}@${version}`;
      if (!libraries.has(key)) {
        libraries.set(key, {
          name: rule.name,
          version,
          source: sourceLabel,
          vulnerable,
          advisory: vulnerable ? rule.advisory : undefined,
          cve: vulnerable ? rule.cve : undefined,
          recommendedVersion: vulnerable ? rule.minSafeVersion : undefined,
        });
      }
    }
  }

  for (const lib of libraries.values()) {
    if (!lib.vulnerable) continue;
    const matchedRule = LIBRARY_RULES.find((r) => r.name === lib.name);
    findings.push({
      id: `lib-vuln-${lib.name.toLowerCase().replace(/[^a-z0-9]/g, '')}-${lib.version}`,
      ruleId: 'SUP-001',
      title: `Librairie JS vulnérable ou obsolète : ${lib.name} v${lib.version}`,
      category: 'supply_chain',
      severity: matchedRule?.severity ?? 'medium',
      confidence: 'high',
      cwe: 'CWE-1104',
      owasp: 'A06:2021 Vulnerable and Outdated Components',
      summary: `La librairie ${lib.name} en version ${lib.version} a été détectée dans \`${lib.source}\`.`,
      impact: `${lib.advisory} (${lib.cve})`,
      attackScenario:
        `1. Un scanner repère le numéro de version ${lib.version} de ${lib.name} dans le fichier ou son en-tête.\n2. Comme cette version a une faille publique documentée (${lib.cve}), l'attaquant sait exactement quelles fonctions du site (ex: fusion d'objets, rendu HTML ou parsing) sont vulnérables sans même avoir besoin de ton code source.`,
      evidence: `Librairie : ${lib.name} ${lib.version} | Référence : ${lib.cve} | Source : ${lib.source}`,
      location: lib.source,
      remediation:
        lib.recommendedVersion === '99.0.0'
          ? `Migre hors d’AngularJS 1.x vers un framework maintenu.`
          : `Mets à jour ${lib.name} vers une version >= ${lib.recommendedVersion}.`,
      aiPrompt: `Mets à jour la dépendance ${lib.name} (actuellement ${lib.version}) vers la dernière version stable >= ${lib.recommendedVersion} et corrige les éventuels breaking changes.`,
    });
  }

  return { libraries: Array.from(libraries.values()), findings };
}
