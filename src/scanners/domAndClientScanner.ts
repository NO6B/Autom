import type {
  Confidence,
  DiscoveredEndpoint,
  Finding,
  PageSnapshot,
  Severity,
} from '../types/audit';
import { extractMatchContext } from './codeContext';

function isLocalhost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname.endsWith('.local')
  );
}

interface JsSinkRule {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  regex: RegExp;
  cwe: string;
  owasp: string;
  summary: string;
  impact: string;
  attackScenario: string;
  remediation: string;
  codeExample?: string;
  aiPrompt: string;
  prodOnly?: boolean;
}

const JS_SINK_RULES: JsSinkRule[] = [
  {
    ruleId: 'DOM-001',
    title: 'Utilisation de eval() ou new Function() détectée dans le JS',
    severity: 'high',
    confidence: 'high',
    regex: /\b(?:eval\s*\(|new\s+Function\s*\()/,
    cwe: 'CWE-95',
    owasp: 'A03:2021 Injection',
    summary:
      'Le code JavaScript chargé utilise `eval()` ou `new Function()`, qui exécute des chaînes de caractères comme du code.',
    impact:
      'Si une entrée utilisateur ou donnée externe atteint cette fonction, cela crée une faille XSS critique et empêche une CSP stricte.',
    attackScenario:
      "1. Une donnée contrôlée par l'utilisateur (ex: paramètre d'URL, réponse API, champ formulaire) est passée à `eval()` ou `new Function()`.\n2. Le navigateur interprète ce texte comme du code JavaScript exécutable avec les mêmes droits que ton propre code (accès aux cookies non-HttpOnly, au DOM et aux requêtes authentifiées).",
    remediation:
      'Remplace `eval()` / `new Function()` par `JSON.parse()` ou une logique structurée sans exécution dynamique de code.',
    aiPrompt:
      'Recherche et remplace toutes les utilisations de `eval()` et `new Function()` dans mon code par des alternatives sûres (ex: `JSON.parse()`).',
  },
  {
    ruleId: 'DOM-002',
    title: 'Injection DOM potentielle via innerHTML / outerHTML / insertAdjacentHTML / document.write',
    severity: 'medium',
    confidence: 'medium',
    regex:
      /(?:\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|createContextualFragment\s*\()/,
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    summary:
      'Des sinks DOM HTML bruts (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`) ont été repérés.',
    impact:
      'Si du contenu non échappé (URL, API, input utilisateur) est inséré via ces sinks, un attaquant peut exécuter du JS (DOM XSS).',
    attackScenario:
      "1. Un utilisateur enregistre un texte contenant des balises HTML (ex: dans un nom de profil, commentaire ou paramètre de recherche).\n2. Lorsque `innerHTML` insère ce texte sans nettoyage préalable, le navigateur interprète les balises et exécute des gestionnaires d'événements JS dans la session des autres visiteurs.",
    remediation:
      'Utilise `textContent` / `innerText` pour le texte brut, ou assainis systématiquement le HTML avec `DOMPurify.sanitize()` avant insertion.',
    codeExample: `// À éviter :\nel.innerHTML = userInput;\n// Sûr :\nel.textContent = userInput;\n// Ou si HTML requis :\nel.innerHTML = DOMPurify.sanitize(userHtml);`,
    aiPrompt:
      'Remplace les assignations `innerHTML` / `insertAdjacentHTML` / `document.write` par `textContent` (ou assainis avec `DOMPurify.sanitize()`) pour prévenir le XSS DOM.',
  },
  {
    ruleId: 'DOM-003',
    title: 'Rendu HTML brut détecté (dangerouslySetInnerHTML / v-html / bypassSecurityTrust)',
    severity: 'medium',
    confidence: 'high',
    regex: /\b(?:dangerouslySetInnerHTML|v-html|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl))\b/,
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    summary:
      'Le code contourne l’échappement automatique du framework (`dangerouslySetInnerHTML`, `v-html` ou Angular `bypassSecurityTrust*`).',
    impact:
      'Sans sanitisation stricte (DOMPurify), toute donnée utilisateur ou tiers affichée ainsi déclenche une faille XSS.',
    attackScenario:
      "1. React/Vue protège par défaut en échappant le texte, mais `dangerouslySetInnerHTML` / `v-html` désactive cette barrière.\n2. Si tu affiches du Markdown converti en HTML ou un texte issu d'une base de données/API tierce, un attaquant peut y glisser du HTML actif exécuté chez tous les lecteurs de la page.",
    remediation:
      'Assainis toute chaîne passée à ces propriétés avec `DOMPurify.sanitize()` ou utilise du JSX/Markdown sécurisé.',
    aiPrompt:
      'Vérifie chaque `dangerouslySetInnerHTML` / `v-html` de mon projet : remplace-les par du JSX sûr ou protège-les systématiquement avec `DOMPurify.sanitize()`.',
  },
  {
    ruleId: 'DOM-004',
    title: 'postMessage avec origine wildcard "*" détecté',
    severity: 'medium',
    confidence: 'high',
    regex: /\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)/,
    cwe: 'CWE-345',
    owasp: 'A01:2021 Broken Access Control',
    summary:
      'Un appel `.postMessage(..., "*")` envoie des messages sans spécifier l’origine cible.',
    impact:
      'Un site tiers intégrant la page ou ouvrant une fenêtre peut intercepter le message.',
    attackScenario:
      "1. Ta page envoie des données (état utilisateur, tokens ou événements internes) via `postMessage(data, '*')`.\n2. Le joker `'*'` autorise n'importe quel domaine parent (iframe) ou fenêtre enfant à recevoir le message et lire son contenu.",
    remediation:
      'Spécifie toujours l’origine exacte en second argument de `postMessage(data, "https://ton-domaine.com")`.',
    aiPrompt:
      "Remplace le targetOrigin `'*'` dans `postMessage` par l'origine exacte attendue et vérifie `event.origin` dans les écouteurs `message`.",
  },
  {
    ruleId: 'DOM-005',
    title: 'Écouteur window.addEventListener("message") détecté (vérifier event.origin)',
    severity: 'low',
    confidence: 'low',
    regex: /addEventListener\s*\(\s*['"]message['"]/,
    cwe: 'CWE-346',
    owasp: 'A01:2021 Broken Access Control',
    summary:
      'Un écouteur d’événements `message` (`postMessage`) est présent dans le code client.',
    impact:
      "Si le gestionnaire ne vérifie pas strictement `event.origin` contre une liste blanche, n'importe quelle fenêtre externe peut lui envoyer des commandes.",
    attackScenario:
      "1. Un site malveillant ouvre ton application dans une `<iframe>` ou popup.\n2. Il envoie un message forgé via `postMessage(...)`.\n3. Sans contrôle strict de `event.origin`, ton écouteur traite ce message comme légitime (ex: modification d'état, navigation ou injection dans le DOM).",
    remediation:
      'Ajoute `if (event.origin !== "https://ton-domaine.com") return;` au tout début du handler.',
    aiPrompt:
      "Vérifie tous mes `addEventListener('message', ...)` pour t'assurer qu'ils valident strictement `event.origin` avant de traiter `event.data`.",
  },
  {
    ruleId: 'DOM-009',
    title: 'Pattern de Prototype Pollution potentiel (__proto__ / constructor.prototype)',
    severity: 'medium',
    confidence: 'low',
    regex: /\b(?:__proto__|constructor\s*\.\s*prototype)\b/,
    cwe: 'CWE-1321',
    owasp: 'A03:2021 Injection',
    summary:
      'Des références à `__proto__` ou `constructor.prototype` sont présentes dans le code client.',
    impact:
      'Dans des fonctions de fusion d’objets (deep merge / query parsing), la pollution de prototype peut altérer la logique applicative ou permettre du DOM XSS via gadgets.',
    attackScenario:
      "1. Un objet JSON ou des paramètres d'URL contenant une clé `__proto__` sont fusionnés naïvement dans un objet JS.\n2. Cette clé modifie `Object.prototype` pour toute la page.\n3. Des propriétés par défaut (`isAdmin`, options de templates, attributs HTML) prennent soudainement une valeur injectée par l'attaquant.",
    remediation:
      'Utilise `Object.create(null)` ou `Map`, filtre les clés `__proto__`, `constructor`, `prototype` lors du parsing d’entrées externes et mets à jour tes librairies utilitaires.',
    aiPrompt:
      'Vérifie les manipulations d’objets/merges dans mon code pour bloquer les clés `__proto__`, `constructor` et `prototype`.',
  },
  {
    ruleId: 'DOM-010',
    title: 'Redirection client potentiellement pilotée par l’URL (Open Redirect)',
    severity: 'medium',
    confidence: 'low',
    regex:
      /(?:location\.href\s*=|location\.replace\s*\(|location\.assign\s*\(|window\.open\s*\()[^\n;]{0,90}(?:location\.search|location\.hash|URLSearchParams|getParam|redirect|next|returnUrl)/i,
    cwe: 'CWE-601',
    owasp: 'A01:2021 Broken Access Control',
    summary:
      'Une redirection JavaScript semble utiliser un paramètre d’URL (`search`, `hash`, `redirect`, `next`, `returnUrl`).',
    impact:
      'Si l’URL cible n’est pas validée (ex: commence par `/` et non `//` ou domaine externe), un attaquant peut rediriger tes utilisateurs vers un site de phishing après connexion.',
    attackScenario:
      "1. L'attaquant envoie un lien légitime vers ton site contenant `?redirect=https://site-phishing.com`.\n2. La victime reconnaît ton vrai domaine et se rassure.\n3. Après chargement ou connexion, ton script redirige automatiquement la victime vers le faux site de phishing pour lui voler ses identifiants.",
    remediation:
      'Valide toute URL de redirection pour n’accepter que des chemins relatifs commençant par `/` (ex: `url.startsWith("/") && !url.startsWith("//")`) ou des origines de confiance.',
    codeExample: `const safeNext = nextUrl.startsWith('/') && !nextUrl.startsWith('//') ? nextUrl : '/';`,
    aiPrompt:
      'Sécurise toutes les redirections utilisant des paramètres URL (`redirect`, `next`, `returnUrl`) en vérifiant que la cible reste sur la même origine ou un chemin relatif sûr.',
  },
  {
    ruleId: 'DOM-011',
    title: 'WebSocket non chiffré (ws://) détecté en production',
    severity: 'high',
    confidence: 'high',
    regex: /['"`]ws:\/\/(?!localhost\b|127\.0\.0\.1\b)[^'"`\s]+['"`]/i,
    cwe: 'CWE-319',
    owasp: 'A02:2021 Cryptographic Failures',
    summary: 'Une connexion WebSocket en clair (`ws://`) vers un hôte distant a été détectée.',
    impact:
      'Le trafic WebSocket peut être intercepté ou injecté en clair sur le réseau (et sera bloqué sur les pages HTTPS).',
    attackScenario:
      "Sur un réseau public (Wi-Fi, café, hôtel), toute personne écoutant le trafic réseau lit en clair tous les messages temps réel (chat, notifications, tokens) échangés sur `ws://`.",
    remediation: 'Utilise exclusivement `wss://` (WebSocket Secure).',
    aiPrompt: 'Remplace toutes les URLs WebSocket `ws://` par `wss://`.',
  },
  {
    ruleId: 'CFG-004',
    title: 'URL de développement (localhost / 127.0.0.1) laissée dans le bundle production',
    severity: 'low',
    confidence: 'medium',
    regex: /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d{2,5})?(?:\/[^\s"'`]*)?/i,
    cwe: 'CWE-489',
    owasp: 'A05:2021 Security Misconfiguration',
    summary:
      'Une URL pointant vers `localhost` ou `127.0.0.1` est encore codée en dur dans un bundle servi en production.',
    impact:
      'Peut casser des fonctionnalités ou révéler l’architecture/ports internes de développement (et exposer à des requêtes locales imprévues).',
    attackScenario:
      "1. Révèle les ports et URLs d'API locales utilisés pendant le développement.\n2. Si l'utilisateur lance un service local sur ce même port, le site en production tentera de communiquer avec son poste local.",
    remediation:
      'Utilise des variables d’environnement dédiées à la production sans fallback `localhost` en build prod.',
    aiPrompt:
      'Supprime les URLs `localhost` / `127.0.0.1` codées en dur dans mes bundles client en production et configure les URLs d’API via variables d’environnement.',
    prodOnly: true,
  },
];

const ENDPOINT_PATTERNS: Array<{
  kind: DiscoveredEndpoint['kind'];
  regex: RegExp;
}> = [
  {
    kind: 'graphql',
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/[a-zA-Z0-9_/-]*graphql[a-zA-Z0-9_/-]*)['"`]/gi,
  },
  {
    kind: 'websocket',
    regex: /['"`](wss?:\/\/[^'"`\s]{4,120})['"`]/gi,
  },
  {
    kind: 'docs',
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/(?:swagger|openapi(?:\.json|\.ya?ml)?|api-docs|redoc)[^'"`\s]{0,40})['"`]/gi,
  },
  {
    kind: 'api',
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/(?:api|v1|v2|v3|trpc|rpc|rest|auth)\/[a-zA-Z0-9_./:-]{2,90})['"`]/gi,
  },
];

export function extractDiscoveredEndpoints(
  snapshot: PageSnapshot
): DiscoveredEndpoint[] {
  const found = new Map<string, DiscoveredEndpoint>();

  const sources: Array<{ label: string; content: string }> = [
    { label: 'HTML Document', content: snapshot.htmlSample },
  ];
  snapshot.scripts.forEach((s, idx) => {
    if (s.contentSample) {
      sources.push({
        label: s.src || `Script inline #${idx + 1}`,
        content: s.contentSample,
      });
    }
  });

  for (const src of sources) {
    for (const { kind, regex } of ENDPOINT_PATTERNS) {
      regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regex.exec(src.content)) !== null) {
        const endpoint = m[1];
        if (!endpoint || endpoint.length > 140) continue;
        // Filter noisy static asset paths
        if (/\.(?:png|jpg|jpeg|svg|css|woff2?|ico|webp)$/i.test(endpoint)) {
          continue;
        }
        const key = `${kind}:${endpoint}`;
        if (!found.has(key)) {
          found.set(key, { endpoint, kind, source: src.label });
        }
        if (found.size >= 80) {
          return Array.from(found.values());
        }
      }
    }
  }

  return Array.from(found.values());
}

export function scanDomAndClient(snapshot: PageSnapshot): Finding[] {
  const findings: Finding[] = [];
  const isHttps = snapshot.protocol === 'https:';
  const isLocal = isLocalhost(snapshot.hostname);

  // 1. Plain HTTP in non-localhost
  if (!isHttps && !isLocal && snapshot.protocol === 'http:') {
    findings.push({
      id: 'trans-plain-http',
      ruleId: 'TRANS-001',
      title: 'Site servi en HTTP non chiffré (sans TLS/HTTPS)',
      category: 'transport_cors',
      severity: 'critical',
      confidence: 'high',
      cwe: 'CWE-319',
      owasp: 'A02:2021 Cryptographic Failures',
      summary: `Le site est accessible en HTTP clair (${snapshot.origin}).`,
      impact:
        'Toutes les requêtes, mots de passe, cookies et données saisies circulent en clair et peuvent être interceptés ou modifiés sur le réseau (Man-in-the-Middle).',
      attackScenario:
        "1. Un utilisateur se connecte sur un réseau Wi-Fi public ou d'entreprise.\n2. Toute personne sur ce réseau peut écouter les paquets HTTP et lire en clair ses identifiants, ou injecter du code JavaScript dans la page avant qu'elle n'arrive au navigateur.",
      evidence: `Protocole détecté : ${snapshot.protocol} sur ${snapshot.hostname}`,
      remediation:
        'Active HTTPS avec redirection automatique HTTP -> HTTPS (gratuit via Vercel, Netlify, Cloudflare ou Let’s Encrypt).',
      aiPrompt:
        'Configure mon déploiement pour forcer HTTPS et rediriger automatiquement tout trafic HTTP vers HTTPS.',
    });
  }

  // 2. Mixed Content
  if (snapshot.mixedContent.length > 0) {
    const activeMixed = snapshot.mixedContent.filter((m) =>
      ['script', 'iframe', 'link', 'form'].includes(m.tag)
    );
    const passiveMixed = snapshot.mixedContent.filter(
      (m) => !['script', 'iframe', 'link', 'form'].includes(m.tag)
    );

    if (activeMixed.length > 0) {
      findings.push({
        id: 'trans-mixed-active',
        ruleId: 'TRANS-002',
        title: `Mixed Content actif détecté (${activeMixed.length} ressource(s) HTTP sur page HTTPS)`,
        category: 'transport_cors',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-311',
        owasp: 'A02:2021 Cryptographic Failures',
        highlightTarget: 'mixed-content',
        summary:
          'Des scripts, feuilles de style, iframes ou formulaires sont chargés en `http://` depuis une page `https://`.',
        impact:
          'Un attaquant réseau peut altérer ces ressources actives et prendre le contrôle complet de la page.',
        attackScenario:
          "1. Même si ta page est en HTTPS, un `<script>` ou `<iframe>` chargé en `http://` n'est pas chiffré.\n2. Sur un réseau non sécurisé, un attaquant intercepte la réponse de ce script HTTP et y ajoute du code malveillant qui s'exécute avec tous les droits sur ta page HTTPS.",
        evidence: activeMixed
          .slice(0, 6)
          .map((m) => `<${m.tag}> ${m.url}`)
          .join('\n'),
        remediation:
          'Passe toutes les URLs en `https://` et ajoute `upgrade-insecure-requests` dans ta CSP.',
        aiPrompt:
          'Remplace toutes les URLs `http://` par `https://` dans mes balises script, link, iframe et form, et ajoute `upgrade-insecure-requests` dans ma CSP.',
      });
    }

    if (passiveMixed.length > 0) {
      findings.push({
        id: 'trans-mixed-passive',
        ruleId: 'TRANS-003',
        title: `Mixed Content passif détecté (${passiveMixed.length} média(s) HTTP)`,
        category: 'transport_cors',
        severity: 'medium',
        confidence: 'high',
        cwe: 'CWE-311',
        owasp: 'A02:2021 Cryptographic Failures',
        highlightTarget: 'mixed-content',
        summary: 'Des images ou médias sont chargés en `http://` sur une page `https://`.',
        impact:
          'Dégrade la sécurité TLS de la page et déclenche des avertissements navigateur.',
        attackScenario:
          "Un attaquant sur le même réseau peut remplacer l'image ou la vidéo HTTP à la volée (contenu trompeur ou suivi IP), et le navigateur retire l'indicateur de connexion sécurisée.",
        evidence: passiveMixed
          .slice(0, 6)
          .map((m) => `<${m.tag}> ${m.url}`)
          .join('\n'),
        remediation: 'Remplace ces URLs médias `http://` par `https://`.',
        aiPrompt: 'Mets à jour toutes les URLs d’images/médias `http://` vers `https://`.',
      });
    }
  }

  // 3. Forms analysis
  for (const form of snapshot.forms) {
    if (form.hasPasswordField && !isHttps && !isLocal) {
      findings.push({
        id: `form-pw-http-${form.selector}`,
        ruleId: 'FORM-001',
        title: 'Formulaire avec mot de passe sur une page non-HTTPS',
        category: 'transport_cors',
        severity: 'critical',
        confidence: 'high',
        cwe: 'CWE-319',
        owasp: 'A02:2021 Cryptographic Failures',
        highlightTarget: 'insecure-forms',
        summary: `Le formulaire ${form.selector} contient un champ mot de passe sur HTTP.`,
        impact: 'Les mots de passe saisis sont transmis en clair sur le réseau.',
        attackScenario:
          "Au moment où l'utilisateur valide le formulaire, son navigateur envoie le mot de passe en texte brut sur le réseau, lisible par tout équipement intermédiaire.",
        evidence: `Formulaire: ${form.selector} | Action: ${form.action}`,
        location: form.selector,
        remediation: 'Passe le site entier en HTTPS avant toute collecte de mot de passe.',
        aiPrompt:
          'Active HTTPS pour toutes les pages contenant des formulaires de connexion/inscription.',
      });
    }

    if (form.isInsecureHttpAction) {
      findings.push({
        id: `form-insecure-action-${form.selector}`,
        ruleId: 'FORM-002',
        title: `Formulaire soumettant ses données vers http:// (${form.selector})`,
        category: 'transport_cors',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-319',
        owasp: 'A02:2021 Cryptographic Failures',
        highlightTarget: 'insecure-forms',
        summary: `L'attribut \`action\` du formulaire pointe vers une URL non chiffrée.`,
        impact: 'Les données saisies dans le formulaire seront envoyées en clair.',
        attackScenario:
          "L'utilisateur pense être protégé par le cadenas HTTPS de la page, mais dès qu'il clique sur Envoyer, les champs du formulaire partent vers une adresse `http://` non chiffrée.",
        evidence: `${form.selector} -> action="${form.action}"`,
        location: form.selector,
        remediation: 'Change l’URL `action` vers `https://` ou un chemin relatif `/...`.',
        aiPrompt: `Corrige l'attribut action du formulaire ${form.selector} pour utiliser HTTPS ou un chemin relatif.`,
      });
    }

    if (form.method === 'POST' && !form.hasHiddenTokenField) {
      findings.push({
        id: `form-no-csrf-${form.selector}`,
        ruleId: 'FORM-003',
        title: `Formulaire POST sans champ token CSRF visible (${form.selector})`,
        category: 'dom_xss',
        severity: 'low',
        confidence: 'low',
        cwe: 'CWE-352',
        owasp: 'A01:2021 Broken Access Control',
        highlightTarget: 'csrf-forms',
        summary: `Le formulaire POST \`${form.selector}\` ne contient pas de champ caché CSRF (\`csrf\`, \`_token\`, \`nonce\`).`,
        impact:
          "Si l'action repose sur des cookies de session sans `SameSite=Strict/Lax` ni en-tête personnalisé vérifié côté serveur, elle peut être exposée au CSRF.",
        attackScenario:
          "Un site tiers peut héberger un formulaire caché pointant vers cette même URL `action` et le soumettre automatiquement lorsque la victime visite ce site tiers.",
        evidence: `${form.selector} | method=${form.method} | action=${form.action}`,
        location: form.selector,
        remediation:
          'Vérifie que ton endpoint backend valide un token CSRF ou que ton authentification passe par `Authorization: Bearer` / Server Actions avec vérification Origin.',
        aiPrompt: `Vérifie la protection CSRF sur le formulaire ${form.selector} (action: ${form.action}) et ajoute un token CSRF ou une vérification Origin côté serveur si nécessaire.`,
      });
    }
  }

  // 4. Reverse Tabnabbing
  if (snapshot.unsafeTargetBlankLinks.length > 0) {
    findings.push({
      id: 'dom-reverse-tabnabbing',
      ruleId: 'DOM-006',
      title: `${snapshot.unsafeTargetBlankLinks.length} lien(s) externe(s) target="_blank" sans rel="noopener"`,
      category: 'dom_xss',
      severity: 'low',
      confidence: 'high',
      cwe: 'CWE-1022',
      owasp: 'A05:2021 Security Misconfiguration',
      highlightTarget: 'tabnabbing',
      summary:
        'Des liens externes s’ouvrant dans un nouvel onglet (`target="_blank"`) n’ont pas `rel="noopener noreferrer"`.',
      impact:
        'La page ouverte peut accéder à `window.opener` dans certains contextes et rediriger l’onglet d’origine vers du phishing.',
      attackScenario:
        "1. L'utilisateur clique sur un lien externe `target=\"_blank\"`.\n2. Sur les navigateurs/contextes sans `noopener` implicite, le nouvel onglet utilise `window.opener.location` pour remplacer ton site en arrière-plan par une fausse page de connexion.\n3. Lorsque l'utilisateur revient sur son premier onglet, il croit être déconnecté et saisit ses identifiants sur le faux site.",
      evidence: snapshot.unsafeTargetBlankLinks
        .slice(0, 6)
        .map((l) => `<a href="${l.href}" rel="${l.rel}">`)
        .join('\n'),
      remediation:
        'Ajoute systématiquement `rel="noopener noreferrer"` sur tous les liens `<a target="_blank">`.',
      codeExample: `<a href="https://example.com" target="_blank" rel="noopener noreferrer">Lien</a>`,
      aiPrompt:
        'Ajoute `rel="noopener noreferrer"` sur toutes les balises `<a>` ayant `target="_blank"` dans mon projet.',
    });
  }

  // 5. Missing Subresource Integrity (SRI)
  const crossOriginScriptsNoSri = snapshot.scripts.filter(
    (s) => s.isCrossOrigin && !s.hasIntegrity && s.src
  );
  const totalNoSri =
    crossOriginScriptsNoSri.length + snapshot.stylesheetsWithoutSri.length;

  if (totalNoSri > 0) {
    findings.push({
      id: 'dom-missing-sri',
      ruleId: 'DOM-007',
      title: `Subresource Integrity (SRI) absent sur ${totalNoSri} ressource(s) externe(s)`,
      category: 'supply_chain',
      severity: crossOriginScriptsNoSri.length > 0 ? 'medium' : 'low',
      confidence: 'high',
      cwe: 'CWE-353',
      owasp: 'A08:2021 Software and Data Integrity Failures',
      summary:
        'Des scripts ou feuilles de style chargés depuis des CDN/domaines tiers n’ont pas d’attribut `integrity="sha384-..."`.',
      impact:
        'Si le CDN tiers est compromis (supply-chain attack), un code malveillant sera exécuté directement sur ton site.',
      attackScenario:
        "1. Ton site charge un script depuis un CDN public sans vérifier son empreinte cryptographique (`integrity`).\n2. Si des attaquants compromettent ce CDN ou le compte du mainteneur du paquet, tous tes visiteurs exécutent automatiquement le script modifié (vol de formulaires/cartes bancaires, Magecart).",
      evidence: [
        ...crossOriginScriptsNoSri.slice(0, 5).map((s) => `script: ${s.src}`),
        ...snapshot.stylesheetsWithoutSri.slice(0, 4).map((u) => `css: ${u}`),
      ].join('\n'),
      remediation:
        'Ajoute les attributs `integrity="sha384-..."` et `crossorigin="anonymous"` sur les ressources CDN statiques, ou bundle-les localement via npm.',
      aiPrompt:
        'Ajoute des attributs SRI (`integrity` + `crossorigin="anonymous"`) sur mes scripts/styles CDN externes statiques, ou bundle-les localement via npm.',
    });
  }

  // 6. Unsandboxed iframes
  const unsandboxedIframes = snapshot.iframes.filter((f) => !f.hasSandbox);
  if (unsandboxedIframes.length > 0) {
    findings.push({
      id: 'dom-unsandboxed-iframes',
      ruleId: 'DOM-008',
      title: `${unsandboxedIframes.length} <iframe> sans attribut sandbox`,
      category: 'dom_xss',
      severity: 'medium',
      confidence: 'high',
      cwe: 'CWE-1021',
      owasp: 'A05:2021 Security Misconfiguration',
      highlightTarget: 'unsandboxed-iframes',
      summary:
        'Une ou plusieurs balises `<iframe>` n’utilisent pas l’attribut `sandbox` pour limiter leurs capacités.',
      impact:
        'Une iframe tierce non sandboxée peut tenter des redirections top-level, popups ou soumissions de formulaires.',
      attackScenario:
        "Si le contenu affiché dans l'iframe est compromis, il peut déclencher des fenêtres popups intempestives, accéder aux capteurs ou rediriger la fenêtre parente sans restriction `sandbox`.",
      evidence: unsandboxedIframes
        .slice(0, 5)
        .map((f) => `<iframe src="${f.src}">`)
        .join('\n'),
      remediation:
        'Ajoute l’attribut `sandbox` avec uniquement les permissions minimales nécessaires.',
      aiPrompt:
        'Ajoute un attribut `sandbox` restrictif sur toutes mes balises `<iframe>` selon le principe du moindre privilège.',
    });
  }

  // 7. Exposed Source Maps (with verified sourcesContent check)
  const scriptsWithSourceMaps = snapshot.scripts.filter((s) => s.sourceMapUrl);
  if (scriptsWithSourceMaps.length > 0) {
    const verifiedWithSources = scriptsWithSourceMaps.filter(
      (s) => s.sourceMapVerified?.hasSourcesContent
    );
    const totalSourcesExposed = verifiedWithSources.reduce(
      (acc, s) => acc + (s.sourceMapVerified?.sourcesCount ?? 0),
      0
    );
    const previewFiles = verifiedWithSources
      .flatMap((s) => s.sourceMapVerified?.sourcesPreview ?? [])
      .slice(0, 6);

    findings.push({
      id: 'cfg-exposed-sourcemaps',
      ruleId: 'CFG-001',
      title:
        verifiedWithSources.length > 0
          ? `CRITIQUE/CONFIG : Code source complet exposé via Source Maps (${totalSourcesExposed} fichiers)`
          : `Source Maps JavaScript exposées (${scriptsWithSourceMaps.length} fichier(s))`,
      category: 'config_leaks',
      severity: isLocal
        ? 'info'
        : verifiedWithSources.length > 0
          ? 'high'
          : 'medium',
      confidence: 'high',
      cwe: 'CWE-540',
      owasp: 'A05:2021 Security Misconfiguration',
      summary:
        verifiedWithSources.length > 0
          ? `${verifiedWithSources.length} fichier(s) .js.map sont accessibles en HTTP 200 et embarquent \`sourcesContent\` (${totalSourcesExposed} fichiers TypeScript/React originaux lisibles en clair).`
          : 'Les fichiers JS chargés contiennent une directive `sourceMappingURL`, permettant de reconstruire le code source original.',
      impact:
        'Permet à n’importe qui de télécharger ton code source original (composants, logique métier, commentaires, routes internes).',
      attackScenario:
        "1. Un attaquant lit l'URL `.js.map` à la fin de ton bundle JS.\n2. Il télécharge le fichier JSON qui contient le dossier `src/` d'origine lisible ligne par ligne (avec noms de variables et commentaires).\n3. Il repère beaucoup plus vite les endpoints cachés, failles de logique ou secrets oubliés.",
      evidence: [
        ...scriptsWithSourceMaps
          .slice(0, 4)
          .map((s) => `${s.src || 'inline'} -> ${s.sourceMapUrl}`),
        ...(previewFiles.length > 0
          ? [`Fichiers sources exposés : ${previewFiles.join(', ')}`]
          : []),
      ].join('\n'),
      remediation:
        'Désactive les source maps publiques en production (Vite: `build.sourcemap: false` ou `hidden`, Next.js: `productionBrowserSourceMaps: false`).',
      codeExample: `// vite.config.ts\nbuild: { sourcemap: false }`,
      aiPrompt:
        'Désactive la génération de source maps publiques en production dans ma configuration Vite / Next.js / Webpack.',
    });
  }

  // 8. JS Dangerous Sinks & Code Context
  for (const rule of JS_SINK_RULES) {
    if (rule.prodOnly && isLocal) continue;

    const matchedLocations: string[] = [];
    let firstCtx: { line: number; column: number; snippet: string } | null =
      null;

    for (let i = 0; i < snapshot.scripts.length; i++) {
      const s = snapshot.scripts[i];
      if (!s.contentSample) continue;
      const m = rule.regex.exec(s.contentSample);
      if (m) {
        const loc = s.src || `Script inline #${i + 1}`;
        matchedLocations.push(loc);
        if (!firstCtx) {
          firstCtx = extractMatchContext(s.contentSample, m.index, m[0].length);
        }
      }
    }

    if (matchedLocations.length > 0) {
      findings.push({
        id: `js-sink-${rule.ruleId.toLowerCase()}`,
        ruleId: rule.ruleId,
        title: rule.title,
        category:
          rule.ruleId.startsWith('CFG')
            ? 'config_leaks'
            : rule.ruleId === 'DOM-011'
              ? 'transport_cors'
              : 'dom_xss',
        severity: rule.severity,
        confidence: rule.confidence,
        cwe: rule.cwe,
        owasp: rule.owasp,
        summary: rule.summary,
        impact: rule.impact,
        attackScenario: rule.attackScenario,
        evidence: `Détecté dans (${matchedLocations.length} script(s)) :\n${matchedLocations.slice(0, 4).join('\n')}`,
        location: matchedLocations[0],
        line: firstCtx?.line,
        column: firstCtx?.column,
        codeSnippet: firstCtx?.snippet,
        remediation: rule.remediation,
        codeExample: rule.codeExample,
        aiPrompt: rule.aiPrompt,
      });
    }
  }

  // 9. Suspicious HTML comments
  const suspiciousComments = snapshot.htmlComments.filter((c) =>
    /(password|passwd|secret|token|api[_-]?key|todo|fixme|hack|admin|debug|cred)/i.test(
      c
    )
  );
  if (suspiciousComments.length > 0) {
    findings.push({
      id: 'cfg-suspicious-comments',
      ruleId: 'CFG-002',
      title: `${suspiciousComments.length} commentaire(s) HTML sensibles ou de debug détecté(s)`,
      category: 'config_leaks',
      severity: 'low',
      confidence: 'medium',
      cwe: 'CWE-615',
      owasp: 'A05:2021 Security Misconfiguration',
      summary:
        'Des commentaires HTML contiennent des mots-clés sensibles (TODO, FIXME, password, token, admin, debug).',
      impact:
        'Les commentaires HTML sont visibles dans le code source et peuvent révéler des pistes internes.',
      attackScenario:
        "Lors de la phase de reconnaissance, un attaquant inspecte le code HTML brut (`Ctrl+U`) à la recherche de `TODO`, `admin`, `password` ou d'URLs d'API cachées laissées en commentaire.",
      evidence: suspiciousComments
        .slice(0, 4)
        .map((c) => `<!-- ${c.slice(0, 120)} -->`)
        .join('\n'),
      remediation: 'Supprime les commentaires internes/debug du HTML en production.',
      aiPrompt:
        'Nettoie tous les commentaires HTML/JSX sensibles ou TODO de debug avant le build de production.',
    });
  }

  // 10. __NEXT_DATA__ / __NUXT_DATA__ sensitive keys exposure
  const ssrPayloads = [
    { name: '#__NEXT_DATA__', data: snapshot.globalHints.nextDataSample },
    { name: '#__NUXT_DATA__', data: snapshot.globalHints.nuxtDataSample },
  ];
  for (const ssr of ssrPayloads) {
    if (!ssr.data) continue;
    const sensitiveFieldMatches = ssr.data.match(
      /"(?:password|passwordHash|hashedPassword|secret|privateKey|apiKey|resetToken|stripeCustomerId|ssn|phoneNumber|salt)"\s*:/gi
    );
    if (sensitiveFieldMatches && sensitiveFieldMatches.length > 0) {
      const uniqueFields = Array.from(new Set(sensitiveFieldMatches));
      findings.push({
        id: `cfg-ssr-leak-${ssr.name}`,
        ruleId: 'CFG-003',
        title: `Données sensibles sérialisées dans ${ssr.name} (${uniqueFields.length} champ(s))`,
        category: 'config_leaks',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-200',
        owasp: 'A01:2021 Broken Access Control',
        summary: `Le payload SSR \`${ssr.name}\` embarqué dans le HTML contient des noms de champs sensibles.`,
        impact:
          'Tout ce qui est retourné par le serveur aux composants clients est lisible en clair dans le DOM.',
        attackScenario:
          "1. Même si ta page n'affiche que le prénom de l'utilisateur, le serveur a transmis l'objet complet dans la balise `<script id=\"__NEXT_DATA__\">`.\n2. N'importe quel visiteur ouvre les DevTools, inspecte ce JSON et récupère les champs privés (hashes, tokens, identifiants internes).",
        evidence: `Champs repérés : ${uniqueFields.slice(0, 6).join(', ')}`,
        location: ssr.name,
        remediation:
          'Filtre strictement les objets retournés par le serveur (DTO / `select` explicite) pour ne jamais sérialiser de hash, token ou champ privé.',
        aiPrompt: `Vérifie mes loaders / getServerSideProps alimentant ${ssr.name} et ajoute un select explicite pour ne jamais sérialiser de champs sensibles vers le client.`,
      });
    }
  }

  return findings;
}
