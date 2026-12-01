import type {
  CapturedHeader,
  CspDirectiveAudit,
  Finding,
  PageSnapshot,
  SubResourceCorsInfo,
} from '../types/audit';

function getHeader(headers: CapturedHeader[], name: string): string | null {
  const target = name.toLowerCase();
  const matches = headers.filter((h) => h.name.toLowerCase() === target);
  if (matches.length === 0) return null;
  return matches.map((m) => m.value).join(', ');
}

function isLocalhostHost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname.endsWith('.local')
  );
}

const BYPASS_PRONE_CDN_HOSTS = [
  'cdn.jsdelivr.net',
  'unpkg.com',
  'cdnjs.cloudflare.com',
  'ajax.googleapis.com',
  '*.googleapis.com',
  'raw.githubusercontent.com',
];

export function analyzeCspDirectives(csp: string): {
  breakdown: CspDirectiveAudit[];
  weaknesses: string[];
  gadgetHosts: string[];
} {
  const breakdown: CspDirectiveAudit[] = [];
  const weaknesses: string[] = [];
  const gadgetHosts: string[] = [];

  const rawDirectives = csp
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);

  const directiveMap = new Map<string, string[]>();
  for (const raw of rawDirectives) {
    const parts = raw.split(/\s+/);
    const name = parts[0].toLowerCase();
    const vals = parts.slice(1);
    directiveMap.set(name, vals);

    let status: CspDirectiveAudit['status'] = 'good';
    const notes: string[] = [];

    if (vals.includes("'unsafe-inline'") && (name === 'script-src' || name === 'default-src')) {
      status = 'bad';
      notes.push("Autorise 'unsafe-inline' (annule la protection XSS)");
      weaknesses.push(`\`${name}\` autorise \`'unsafe-inline'\``);
    }
    if (vals.includes("'unsafe-eval'")) {
      status = 'bad';
      notes.push("Autorise 'unsafe-eval' (eval / new Function)");
      weaknesses.push(`\`${name}\` autorise \`'unsafe-eval'\``);
    }
    if (vals.includes('*')) {
      status = 'bad';
      notes.push('Contient wildcard *');
      weaknesses.push(`\`${name}\` contient un joker \`*\``);
    }
    if (vals.some((v) => v.toLowerCase().startsWith('http:'))) {
      status = 'bad';
      notes.push('Autorise des origines http:// non chiffrées');
      weaknesses.push(`\`${name}\` autorise \`http:\``);
    }

    if (name === 'script-src' && !vals.includes("'strict-dynamic'")) {
      for (const cdn of BYPASS_PRONE_CDN_HOSTS) {
        if (vals.some((v) => v.toLowerCase().includes(cdn))) {
          if (status === 'good') status = 'warn';
          gadgetHosts.push(cdn);
          notes.push(`CDN permissif (${cdn}) exposant à des gadgets JSONP/Angular sans 'strict-dynamic'`);
        }
      }
    }

    if (notes.length === 0) {
      notes.push('Directive restreinte');
    }

    breakdown.push({
      directive: name,
      values: vals,
      status,
      note: notes.join(' ; '),
    });
  }

  if (!directiveMap.has('frame-ancestors')) {
    weaknesses.push('Directive `frame-ancestors` absente');
    breakdown.push({
      directive: 'frame-ancestors',
      values: ['(absente)'],
      status: 'warn',
      note: 'Recommandé pour bloquer le Clickjacking',
    });
  }
  if (!directiveMap.has('object-src')) {
    weaknesses.push("Directive `object-src 'none'` absente");
    breakdown.push({
      directive: 'object-src',
      values: ['(absente)'],
      status: 'warn',
      note: "Recommandé : object-src 'none'",
    });
  }
  if (!directiveMap.has('base-uri')) {
    weaknesses.push("Directive `base-uri 'self'` absente");
    breakdown.push({
      directive: 'base-uri',
      values: ['(absente)'],
      status: 'warn',
      note: "Recommandé : base-uri 'self' ou 'none'",
    });
  }

  return { breakdown, weaknesses, gadgetHosts };
}

export function scanHeaders(
  snapshot: PageSnapshot,
  headers: CapturedHeader[],
  corsObservations: SubResourceCorsInfo[]
): { findings: Finding[]; cspBreakdown: CspDirectiveAudit[] } {
  const findings: Finding[] = [];
  let cspBreakdown: CspDirectiveAudit[] = [];
  const isHttps = snapshot.protocol === 'https:';
  const isLocal = isLocalhostHost(snapshot.hostname);

  const hasCapturedHeaders = headers.length > 0;
  if (!hasCapturedHeaders) {
    findings.push({
      id: 'hdr-not-captured',
      ruleId: 'HDR-000',
      title: 'En-têtes HTTP non capturés pour cet onglet',
      category: 'headers',
      severity: 'info',
      confidence: 'high',
      cwe: 'CWE-693',
      owasp: 'A05:2021 Security Misconfiguration',
      summary:
        "La page était déjà chargée avant l'activation de l'extension. Les en-têtes de réponse HTTP n'ont pas encore été interceptés.",
      impact:
        'Impossible de vérifier CSP, HSTS, X-Frame-Options, COOP et Cache-Control côté réponse serveur sans recharger la page.',
      attackScenario:
        "Pas une faille en soi : l'extension observe les en-têtes au moment où la page est chargée depuis le serveur.",
      evidence: '0 en-tête HTTP en cache pour cet onglet.',
      remediation:
        'Recharge la page (F5 / Cmd+R) puis clique sur « Rescanner » pour capturer tous les en-têtes HTTP.',
      aiPrompt:
        'Vérifie que mon serveur ou fichier de configuration (vercel.json, next.config, netlify.toml, nginx) envoie bien les en-têtes de sécurité HTTP : Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options et Referrer-Policy.',
    });
  } else {
    // 1. Content-Security-Policy
    const metaCsp = snapshot.metaTags.find(
      (m) => m.name.toLowerCase() === 'content-security-policy'
    )?.content;
    const csp = getHeader(headers, 'content-security-policy') || metaCsp || null;

    if (!csp) {
      findings.push({
        id: 'hdr-missing-csp',
        ruleId: 'HDR-001',
        title: 'En-tête Content-Security-Policy (CSP) absent',
        category: 'headers',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        summary:
          "Aucune politique CSP (Content-Security-Policy) n'est définie pour restreindre les scripts, styles et requêtes autorisés.",
        impact:
          "En cas de faille XSS, un attaquant peut exécuter n'importe quel script externe et exfiltrer les données utilisateurs ou tokens.",
        attackScenario:
          "1. Si un seul champ du site (commentaire, profil, paramètre d'URL) permet une injection HTML/JS (XSS), le navigateur n'a aucune règle pour l'en empêcher.\n2. Le script injecté peut librement charger des scripts externes et envoyer les cookies/données de la victime vers un domaine tiers.",
        evidence: 'En-tête Content-Security-Policy introuvable.',
        remediation:
          "Définis une CSP stricte limitant `default-src 'self'`, les domaines autorisés pour `script-src`, `object-src 'none'`, `base-uri 'self'` et `frame-ancestors 'none'`.",
        codeExample: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';`,
        aiPrompt:
          "Ajoute un en-tête HTTP Content-Security-Policy (CSP) strict adapté à mon projet. Bloque object-src 'none', base-uri 'self', frame-ancestors 'none' et n'autorise que les domaines légitimes.",
      });
    } else {
      const parsed = analyzeCspDirectives(csp);
      cspBreakdown = parsed.breakdown;

      if (parsed.weaknesses.length > 0 || parsed.gadgetHosts.length > 0) {
        const hasSevere =
          csp.toLowerCase().includes("'unsafe-inline'") ||
          csp.toLowerCase().includes("'unsafe-eval'") ||
          parsed.gadgetHosts.length > 0;

        const details = [
          ...parsed.weaknesses,
          ...(parsed.gadgetHosts.length > 0
            ? [`CDN permissifs dans script-src (${parsed.gadgetHosts.join(', ')}) pouvant servir de bypass CSP`]
            : []),
        ];

        findings.push({
          id: 'hdr-weak-csp',
          ruleId: 'HDR-002',
          title: 'Politique Content-Security-Policy (CSP) contournable ou trop permissive',
          category: 'headers',
          severity: hasSevere ? 'medium' : 'low',
          confidence: 'high',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          summary: `Faiblesses identifiées dans la CSP : ${details.join(' ; ')}.`,
          impact:
            "Des directives comme `'unsafe-inline'`, `'unsafe-eval'`, `*` ou des CDN entiers dans `script-src` permettent souvent de contourner la CSP lors d'un XSS.",
          attackScenario:
            "1. Avec `'unsafe-inline'`, tout attribut événementiel ou balise script injectée directement dans le HTML s'exécute malgré la CSP.\n2. Avec un CDN entier autorisé sans nonce/`strict-dynamic`, un attaquant peut charger une ancienne librairie ou un endpoint JSONP hébergé sur ce même CDN pour exécuter son code.",
          evidence: `CSP observée : ${csp.slice(0, 320)}${csp.length > 320 ? '…' : ''}`,
          remediation:
            "Utilise `'strict-dynamic'` avec nonces/hashes, supprime `'unsafe-inline'` / `'unsafe-eval'`, restreins les chemins CDN exacts et ajoute `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.",
          codeExample: `Content-Security-Policy: default-src 'self'; script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';`,
          aiPrompt: `Renforce ma Content-Security-Policy actuelle (${csp.slice(0, 200)}) pour supprimer 'unsafe-inline'/'unsafe-eval'/wildcards CDN, ajouter object-src 'none', base-uri 'self' et frame-ancestors 'none'.`,
        });
      }
    }

    // 2. HSTS
    const hsts = getHeader(headers, 'strict-transport-security');
    if (isHttps && !isLocal) {
      if (!hsts) {
        findings.push({
          id: 'hdr-missing-hsts',
          ruleId: 'HDR-003',
          title: 'En-tête HSTS (Strict-Transport-Security) manquant',
          category: 'headers',
          severity: 'medium',
          confidence: 'high',
          cwe: 'CWE-319',
          owasp: 'A02:2021 Cryptographic Failures',
          summary: "Le site sert en HTTPS mais n'impose pas HSTS au navigateur.",
          impact:
            'Exposition au downgrade SSL (SSL stripping) lors de la première connexion HTTP sur un réseau non fiable.',
          attackScenario:
            "1. Un utilisateur sur un Wi-Fi public tape `tonsite.com` sans préciser `https://`.\n2. Le navigateur tente d'abord une connexion HTTP en clair.\n3. Sans HSTS mémorisé, un attaquant sur le même réseau intercepte cette première requête avant la redirection HTTPS et sert une copie HTTP en clair.",
          evidence: 'En-tête Strict-Transport-Security absent sur une origine HTTPS.',
          remediation:
            'Ajoute `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.',
          codeExample: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`,
          aiPrompt:
            'Configure mon hébergement ou serveur web pour renvoyer l’en-tête `Strict-Transport-Security: max-age=31536000; includeSubDomains` sur toutes les réponses HTTPS.',
        });
      } else {
        const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
        const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
        if (maxAge < 15552000) {
          findings.push({
            id: 'hdr-weak-hsts',
            ruleId: 'HDR-004',
            title: 'Durée HSTS trop courte (max-age < 6 mois)',
            category: 'headers',
            severity: 'low',
            confidence: 'high',
            cwe: 'CWE-319',
            owasp: 'A02:2021 Cryptographic Failures',
            summary: `HSTS est configuré avec max-age=${maxAge}s (recommandé : >= 31536000s / 1 an).`,
            impact: 'La protection contre le downgrade HTTP expire trop rapidement.',
            attackScenario:
              "Si l'utilisateur ne revient pas sur le site avant l'expiration de `max-age`, son navigateur oublie la règle HSTS et redevient vulnérable au downgrade HTTP sur un réseau hostile.",
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation: 'Augmente `max-age` à `31536000` et ajoute `includeSubDomains`.',
            aiPrompt:
              'Mets à jour mon en-tête Strict-Transport-Security pour utiliser `max-age=31536000; includeSubDomains`.',
          });
        }
      }
    }

    // 3. Clickjacking
    const xfo = getHeader(headers, 'x-frame-options');
    const hasFrameAncestors = Boolean(
      csp && csp.toLowerCase().includes('frame-ancestors')
    );
    if (!xfo && !hasFrameAncestors) {
      findings.push({
        id: 'hdr-missing-clickjacking',
        ruleId: 'HDR-005',
        title: 'Protection anti-Clickjacking absente (X-Frame-Options / frame-ancestors)',
        category: 'headers',
        severity: 'medium',
        confidence: 'high',
        cwe: 'CWE-1021',
        owasp: 'A04:2021 Insecure Design',
        summary:
          "Ni `X-Frame-Options` ni la directive CSP `frame-ancestors` ne sont configurés.",
        impact:
          'Un site tiers peut charger ton application dans une `<iframe>` invisible (Clickjacking).',
        attackScenario:
          "1. L'attaquant crée une page piège attrayante (ex: un jeu ou un bouton « Gagner un lot »).\n2. Il superpose ton site dans une `<iframe>` totalement transparente (`opacity: 0`) alignée sur un bouton sensible (ex: « Supprimer mon compte » ou « Confirmer le virement »).\n3. La victime croit cliquer sur le site piège, mais clique en réalité dans ta session authentifiée.",
        evidence: 'X-Frame-Options absent et CSP frame-ancestors absent.',
        remediation:
          "Ajoute `X-Frame-Options: DENY` (ou `SAMEORIGIN`) et `frame-ancestors 'none'` dans ta CSP.",
        codeExample: `X-Frame-Options: DENY`,
        aiPrompt:
          "Ajoute les en-têtes `X-Frame-Options: DENY` et `frame-ancestors 'none'` dans ma CSP.",
      });
    }

    // 4. X-Content-Type-Options
    const xcto = getHeader(headers, 'x-content-type-options');
    if (!xcto || xcto.toLowerCase() !== 'nosniff') {
      findings.push({
        id: 'hdr-missing-nosniff',
        ruleId: 'HDR-006',
        title: 'En-tête X-Content-Type-Options: nosniff manquant',
        category: 'headers',
        severity: 'low',
        confidence: 'high',
        cwe: 'CWE-16',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: "Le navigateur peut tenter de deviner le type MIME d'un fichier.",
        impact: 'Risque d’exécution de fichiers uploadés comme du HTML/JS actif.',
        attackScenario:
          "1. Un utilisateur téléverse un fichier déguisé en image (`.jpg` ou `.txt`) contenant du code HTML/JS.\n2. Si le serveur renvoie un type MIME imprécis et qu'il manque `nosniff`, le navigateur peut « deviner » qu'il s'agit de HTML et exécuter le script sur ton domaine.",
        evidence: xcto ? `Valeur actuelle : ${xcto}` : 'En-tête X-Content-Type-Options absent.',
        remediation: 'Ajoute systématiquement `X-Content-Type-Options: nosniff`.',
        codeExample: `X-Content-Type-Options: nosniff`,
        aiPrompt:
          'Ajoute l’en-tête HTTP `X-Content-Type-Options: nosniff` sur toutes les réponses.',
      });
    }

    // 5. Referrer-Policy
    const referrerPolicy = getHeader(headers, 'referrer-policy');
    if (
      !referrerPolicy ||
      ['unsafe-url', 'no-referrer-when-downgrade'].includes(
        referrerPolicy.toLowerCase().trim()
      )
    ) {
      findings.push({
        id: 'hdr-weak-referrer',
        ruleId: 'HDR-007',
        title: referrerPolicy
          ? `Referrer-Policy trop permissive (${referrerPolicy})`
          : 'En-tête Referrer-Policy manquant',
        category: 'headers',
        severity: 'low',
        confidence: 'high',
        cwe: 'CWE-200',
        owasp: 'A01:2021 Broken Access Control',
        summary: "La politique de Referrer n'est pas restreinte explicitement.",
        impact:
          "Fuite potentielle d'URLs complètes (tokens/IDs dans les paramètres query) vers des domaines externes.",
        attackScenario:
          "1. Un utilisateur consulte une page privée contenant un lien de réinitialisation ou un token dans l'URL (`?token=...`).\n2. Il clique sur un lien externe ou une image tierce.\n3. Le navigateur transmet l'URL complète (avec le token) dans l'en-tête HTTP `Referer` au site externe.",
        evidence: referrerPolicy
          ? `Referrer-Policy: ${referrerPolicy}`
          : 'En-tête Referrer-Policy absent.',
        remediation:
          'Configure `Referrer-Policy: strict-origin-when-cross-origin` ou `no-referrer`.',
        codeExample: `Referrer-Policy: strict-origin-when-cross-origin`,
        aiPrompt:
          'Ajoute l’en-tête `Referrer-Policy: strict-origin-when-cross-origin` à mon site.',
      });
    }

    // 6. Permissions-Policy
    const permPolicy = getHeader(headers, 'permissions-policy');
    if (!permPolicy) {
      findings.push({
        id: 'hdr-missing-permissions',
        ruleId: 'HDR-008',
        title: 'En-tête Permissions-Policy absent',
        category: 'headers',
        severity: 'info',
        confidence: 'high',
        cwe: 'CWE-16',
        owasp: 'A05:2021 Security Misconfiguration',
        summary:
          "Les API sensibles du navigateur (caméra, micro, géolocalisation) ne sont pas explicitement restreintes.",
        impact: 'Surface inutilement exposée aux scripts tiers ou iframes.',
        attackScenario:
          "Si un script tiers (analytics, widget) ou une iframe est compromis, aucune politique navigateur ne l'empêche de tenter d'accéder à la caméra, au micro ou à la géolocalisation.",
        evidence: 'En-tête Permissions-Policy absent.',
        remediation:
          'Ajoute `Permissions-Policy: camera=(), microphone=(), geolocation=()`.',
        codeExample: `Permissions-Policy: camera=(), microphone=(), geolocation=()`,
        aiPrompt:
          'Ajoute un en-tête `Permissions-Policy: camera=(), microphone=(), geolocation=()` à mon application.',
      });
    }

    // 7. Cross-Origin Isolation (COOP / CORP)
    const coop = getHeader(headers, 'cross-origin-opener-policy');
    if (!coop) {
      findings.push({
        id: 'hdr-missing-coop',
        ruleId: 'HDR-010',
        title: 'En-tête Cross-Origin-Opener-Policy (COOP) absent',
        category: 'headers',
        severity: 'info',
        confidence: 'high',
        cwe: 'CWE-346',
        owasp: 'A05:2021 Security Misconfiguration',
        summary:
          "La fenêtre de ton site n'est pas isolée des autres fenêtres cross-origin (Spectre / XS-Leaks).",
        impact:
          'Une popup ouverte depuis un site tiers peut garder une référence limitée à la fenêtre ou faciliter certaines attaques XS-Leaks.',
        attackScenario:
          "Un site malveillant ouvre ton application via `window.open()` et utilise la référence de fenêtre partagée (`window.opener` / mesures temporelles) pour inférer des informations d'état (utilisateur connecté ou non).",
        evidence: 'En-tête Cross-Origin-Opener-Policy absent.',
        remediation:
          'Ajoute `Cross-Origin-Opener-Policy: same-origin` (ou `same-origin-allow-popups` si OAuth popup utilisé).',
        codeExample: `Cross-Origin-Opener-Policy: same-origin-allow-popups`,
        aiPrompt:
          'Ajoute `Cross-Origin-Opener-Policy: same-origin-allow-popups` (ou `same-origin`) dans mes en-têtes HTTP de sécurité.',
      });
    }

    // 8. Cache-Control on potentially authenticated HTML document
    const cacheControl = getHeader(headers, 'cache-control') || '';
    const hasSetCookie = Boolean(getHeader(headers, 'set-cookie'));
    if (
      hasSetCookie &&
      (!cacheControl.toLowerCase().includes('no-store') &&
        !cacheControl.toLowerCase().includes('private'))
    ) {
      findings.push({
        id: 'hdr-cache-with-cookie',
        ruleId: 'HDR-011',
        title: 'Réponse HTML avec Set-Cookie mais sans Cache-Control: private / no-store',
        category: 'headers',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-524',
        owasp: 'A05:2021 Security Misconfiguration',
        summary:
          'La page émet un `Set-Cookie` tout en n’interdisant pas le caching partagé (`no-store` / `private`).',
        impact:
          'Risque de mise en cache de pages personnalisées ou cookies sur un CDN/proxy intermédiaire (Web Cache Deception).',
        attackScenario:
          "1. Une page génère un cookie ou des données privées sans interdire la mise en cache partagée.\n2. Si un CDN est trompé pour mettre cette URL en cache, le visiteur suivant peut recevoir la réponse contenant les données ou l'en-tête de session de l'utilisateur précédent.",
        evidence: `Cache-Control: ${cacheControl || '(absent)'} | Set-Cookie présent`,
        remediation:
          'Définis `Cache-Control: private, no-cache, no-store, must-revalidate` sur les pages authentifiées ou émettant des cookies.',
        aiPrompt:
          'Configure `Cache-Control: private, no-store` sur toutes les routes qui définissent des cookies ou servent des données utilisateur privées.',
      });
    }

    // 9. Server / Technology Information Disclosure
    const leakyHeaders = [
      'x-powered-by',
      'x-aspnet-version',
      'x-aspnetmvc-version',
      'server',
    ];
    for (const hName of leakyHeaders) {
      const val = getHeader(headers, hName);
      if (!val) continue;
      if (
        hName === 'server' &&
        !/[\d.]/.test(val) &&
        val.toLowerCase() !== 'express'
      ) {
        continue;
      }
      findings.push({
        id: `hdr-leak-${hName}`,
        ruleId: 'HDR-009',
        title: `Divulgation de version serveur via l'en-tête "${hName}"`,
        category: 'headers',
        severity: 'low',
        confidence: 'high',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: `L'en-tête \`${hName}\` révèle la pile technique ou sa version (${val}).`,
        impact:
          'Facilite le ciblage par des scanners automatisés recherchant des CVE spécifiques à cette version.',
        attackScenario:
          "1. Un scanner automatique lit les en-têtes HTTP de ton site.\n2. Connaissant exactement le serveur et sa version (ex: `Nginx 1.18` ou `Express`), il teste immédiatement les vulnérabilités publiques (CVE) connues pour cette version précise.",
        evidence: `${hName}: ${val}`,
        remediation:
          'Désactive ou masque ces en-têtes (ex: `app.disable("x-powered-by")` sur Express, `poweredByHeader: false` dans `next.config`, `server_tokens off;` dans Nginx).',
        codeExample: `// Express:\napp.disable('x-powered-by');\n// Next.js (next.config.js):\npoweredByHeader: false`,
        aiPrompt: `Supprime l'en-tête \`${hName}: ${val}\` dans la configuration de mon serveur / framework.`,
      });
    }

    // 10. CORS on main document
    const mainAcao = getHeader(headers, 'access-control-allow-origin');
    const mainAcac = getHeader(headers, 'access-control-allow-credentials');
    if (mainAcao === '*' && mainAcac?.toLowerCase() === 'true') {
      findings.push({
        id: 'cors-wildcard-creds-main',
        ruleId: 'CORS-001',
        title: 'Configuration CORS dangereuse (* avec Credentials: true)',
        category: 'transport_cors',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-942',
        owasp: 'A01:2021 Broken Access Control',
        summary:
          "Le serveur renvoie `Access-Control-Allow-Origin: *` combiné à `Access-Control-Allow-Credentials: true`.",
        impact:
          'Indique une mauvaise configuration CORS côté backend exposant potentiellement des données authentifiées.',
        attackScenario:
          "Les navigateurs bloquent `*` avec `credentials: true`, mais cette erreur révèle souvent un middleware CORS bricolé qui risque de refléter aveuglément `Origin` et permettre à n'importe quel site tiers de lire les réponses authentifiées de la victime.",
        evidence: `Access-Control-Allow-Origin: ${mainAcao} | Access-Control-Allow-Credentials: ${mainAcac}`,
        remediation:
          'Utilise une allowlist stricte de domaines autorisés au lieu de `*`.',
        aiPrompt:
          "Corrige ma configuration CORS backend : remplace `origin: '*'` par une allowlist explicite de mes domaines autorisés.",
      });
    }
  }

  // 11. Sub-resource / API CORS observations
  const seenCorsUrls = new Set<string>();
  for (const obs of corsObservations) {
    if (seenCorsUrls.has(obs.url)) continue;
    seenCorsUrls.add(obs.url);

    const acao = obs.allowOrigin?.trim();
    const acac = obs.allowCredentials?.trim().toLowerCase();
    if (!acao) continue;

    if (acao === '*' && acac === 'true') {
      findings.push({
        id: `cors-sub-wildcard-creds-${seenCorsUrls.size}`,
        ruleId: 'CORS-002',
        title: 'API / Requête avec CORS `*` et `Allow-Credentials: true`',
        category: 'transport_cors',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-942',
        owasp: 'A01:2021 Broken Access Control',
        summary: `Une réponse réseau vers ${obs.url} combine wildcard CORS et credentials.`,
        impact:
          'Risque de fuite de données utilisateur si le backend reflète dynamiquement Origin.',
        attackScenario:
          "Si le serveur répond avec le domaine de l'appelant + `Allow-Credentials: true`, un site externe visité par un utilisateur connecté peut faire une requête `fetch(..., { credentials: 'include' })` et lire ses données privées.",
        evidence: `URL: ${obs.url}\nAccess-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
        location: obs.url,
        remediation:
          'Restreins `Access-Control-Allow-Origin` aux domaines exacts de ton frontend.',
        aiPrompt: `Vérifie la configuration CORS de l'endpoint ${obs.url} : n'autorise que mon domaine frontend exact au lieu de '*'.`,
      });
    } else if (acao === snapshot.origin && acac === 'true') {
      findings.push({
        id: `cors-sub-origin-creds-${seenCorsUrls.size}`,
        ruleId: 'CORS-003',
        title: 'Endpoint API acceptant les requêtes CORS authentifiées (à vérifier)',
        category: 'transport_cors',
        severity: 'info',
        confidence: 'medium',
        cwe: 'CWE-942',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: `L'endpoint ${obs.url} autorise \`${acao}\` avec \`Allow-Credentials: true\`.`,
        impact:
          "Si le backend reflète aveuglément n'importe quel en-tête `Origin` entrant, tout site tiers pourrait lire des données authentifiées.",
        attackScenario:
          "1. Un attaquant attire un utilisateur connecté sur un site externe qu'il contrôle.\n2. Ce site envoie une requête vers ton API avec son propre `Origin`.\n3. Si ton backend recopie cet `Origin` sans liste blanche, le navigateur autorise le site tiers à lire les données privées de la victime.",
        evidence: `URL: ${obs.url}\nACAO: ${acao} | ACAC: ${acac}`,
        location: obs.url,
        remediation:
          'Assure-toi que le backend valide `Origin` contre une liste blanche fixe.',
        aiPrompt: `Vérifie dans mon code backend pour ${obs.url} que l'en-tête Origin est comparé à une liste blanche stricte.`,
      });
    }
  }

  return { findings, cspBreakdown };
}
