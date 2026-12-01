function z(e) {
  return e === "localhost" || e === "127.0.0.1" || e === "[::1]" || e.endsWith(".local");
}
function B(e, n) {
  const s = [], i = z(e.hostname), r = e.protocol === "https:", c = [
    { label: "HTML Document", text: e.htmlSample }
  ];
  e.scripts.forEach((t, o) => {
    t.contentSample && c.push({
      label: t.src || `Script inline #${o + 1}`,
      text: t.contentSample
    });
  }), e.globalHints.nextDataSample && c.push({
    label: "#__NEXT_DATA__",
    text: e.globalHints.nextDataSample
  });
  for (const t of e.serviceWorkers) {
    if (!t.contentSample) continue;
    const o = /caches\.open|cache\.put\(|cacheFirst/i.test(
      t.contentSample
    ), u = /\/api\/|\/auth\/|Authorization/i.test(
      t.contentSample
    ), p = /pathname\.startsWith\(['"]\/api['"]\)|!.*\/api|networkOnly/i.test(
      t.contentSample
    );
    o && (!p || u) && s.push({
      id: `sw-cache-risk-${t.scriptUrl}`,
      ruleId: "SW-001",
      title: "Service Worker actif : vérifier le caching des routes API/auth",
      category: "cookies_storage",
      severity: "medium",
      confidence: "medium",
      cwe: "CWE-524",
      owasp: "A05:2021 Security Misconfiguration",
      summary: `Un Service Worker (${t.scriptUrl}) met en cache des requêtes HTTP côté navigateur.`,
      impact: "Si les routes `/api/*` ou authentifiées ne sont pas explicitement exclues (NetworkOnly), des données utilisateur privées peuvent rester accessibles hors-ligne ou après déconnexion.",
      attackScenario: "1. Un utilisateur consulte son tableau de bord sur un ordinateur partagé, puis se déconnecte.\n2. Le Service Worker ayant mis en cache la réponse `/api/me` dans Cache Storage, la personne suivante peut inspecter le Cache Storage du navigateur ou charger la page hors-ligne et revoir les données précédentes.",
      evidence: `Service Worker : ${t.scriptUrl} | Scope : ${t.scope}`,
      location: t.scriptUrl,
      remediation: "Exclus explicitement `/api/`, `/auth/` et toute requête contenant un header `Authorization` du cache du Service Worker, et vide les caches à la déconnexion.",
      aiPrompt: `Vérifie mon Service Worker (${t.scriptUrl}) pour t'assurer qu'il exclut strictement toutes les routes \`/api/\`, \`/auth/\` et réponses authentifiées du cache.`
    });
  }
  for (const t of c) {
    const o = t.text.match(
      /https:\/\/[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasestorage\.app|[a-z0-9-]+\.appspot\.com/i
    );
    if (o) {
      s.push({
        id: "baas-firebase-rules",
        ruleId: "BAAS-001",
        title: "Configuration Firebase exposée — Vérifier Firestore / Storage Rules",
        category: "config_leaks",
        severity: "info",
        confidence: "high",
        cwe: "CWE-284",
        owasp: "A01:2021 Broken Access Control",
        summary: `Une configuration Firebase (${o[0]}) est présente côté client.`,
        impact: "En vibe-coding, l’erreur la plus fréquente est de laisser les règles Firestore/Realtime DB/Storage en mode test (`allow read, write: if true;`), ce qui ouvre toute la base en écriture/lecture publique.",
        attackScenario: "1. L'attaquant récupère l'identifiant du projet (`projectId` / `databaseURL`) dans le code JS.\n2. Il interroge directement l'API REST publique de Firestore ou Realtime Database depuis son poste.\n3. Si les Security Rules sont en mode test ou permissives, il télécharge ou modifie toutes les collections sans passer par ton application.",
        evidence: `Référence détectée : ${o[0]} (dans ${t.label})`,
        location: t.label,
        remediation: "Vérifie dans la console Firebase que tes Firestore/Storage Rules exigent `request.auth != null && request.auth.uid == userId`.",
        aiPrompt: "Audite mes fichiers `firestore.rules` et `storage.rules` pour bloquer tout accès public non authentifié et restreindre chaque document à `request.auth.uid == resource.data.userId`."
      });
      break;
    }
  }
  if (r && !i) {
    const t = n.filter(
      (o) => /^(?:next-auth\.session-token|authjs\.session-token|better-auth\.session_token)$/i.test(
        o.name
      )
    );
    t.length > 0 && s.push({
      id: "baas-auth-cookie-prefix",
      ruleId: "BAAS-002",
      title: `Cookie de session Auth (${t[0].name}) sans préfixe __Secure-`,
      category: "cookies_storage",
      severity: "medium",
      confidence: "high",
      cwe: "CWE-614",
      owasp: "A07:2021 Identification and Authentication Failures",
      summary: `Le cookie \`${t[0].name}\` n'utilise pas le préfixe \`__Secure-\` ou \`__Host-\` en HTTPS.`,
      impact: "Sans préfixe `__Secure-`/`__Host-`, un sous-domaine compromis ou une origine HTTP peut potentiellement écraser le cookie de session (session fixation).",
      attackScenario: "Un sous-domaine moins sécurisé ou une connexion HTTP interceptée pourrait définir un cookie portant exactement le même nom de session afin de forcer la victime à utiliser un identifiant connu de l'attaquant.",
      evidence: `Cookie : ${t.map((o) => o.name).join(", ")}`,
      remediation: "Active `useSecureCookies: true` (NextAuth/Auth.js) ou vérifie que `BETTER_AUTH_URL` / `NEXTAUTH_URL` commence bien par `https://`.",
      aiPrompt: "Vérifie ma configuration NextAuth / Auth.js / BetterAuth pour activer les cookies préfixés `__Secure-` en production HTTPS."
    });
    for (const o of c)
      if (/NEXTAUTH_URL["']?\s*[:=]\s*["']http:\/\/localhost/i.test(o.text)) {
        s.push({
          id: "baas-nextauth-localhost",
          ruleId: "BAAS-002",
          title: "NEXTAUTH_URL configurée sur localhost en production",
          category: "config_leaks",
          severity: "high",
          confidence: "high",
          cwe: "CWE-489",
          owasp: "A05:2021 Security Misconfiguration",
          summary: "Référence à `NEXTAUTH_URL=http://localhost...` détectée dans un environnement distant.",
          impact: "Casse les callbacks OAuth et peut provoquer des redirections vers localhost après connexion.",
          attackScenario: "Après la connexion OAuth, l'utilisateur est redirigé vers `http://localhost:...`. S'il a un service local ou un outil sur ce port, le jeton ou le code d'autorisation dans l'URL peut lui être transmis en local.",
          evidence: `Détecté dans ${o.label}`,
          location: o.label,
          remediation: "Définis `NEXTAUTH_URL` avec l’URL HTTPS publique exacte dans tes variables d’environnement de production.",
          aiPrompt: "Vérifie la configuration `NEXTAUTH_URL` / `AUTH_URL` pour utiliser l’URL HTTPS de production au lieu de localhost."
        });
        break;
      }
  }
  for (const t of c) {
    const o = t.text.match(/\bpk_(live|test)_[A-Za-z0-9]{20,}\b/);
    if (o) {
      const u = o[1] === "test" && !i;
      s.push({
        id: "baas-clerk-check",
        ruleId: "BAAS-003",
        title: u ? "Clé Clerk de TEST (pk_test_) utilisée en production" : "Authentification Clerk détectée — Vérifier la validation JWT côté API",
        category: "config_leaks",
        severity: u ? "medium" : "info",
        confidence: "high",
        cwe: "CWE-287",
        owasp: "A07:2021 Identification and Authentication Failures",
        summary: u ? "Une clé publique Clerk de développement (`pk_test_`) est active sur un domaine public." : "Clerk est détecté côté client (`pk_live_`).",
        impact: u ? "Environnement de test exposé en production (limites d’utilisateurs, emails dev, bypass possibles)." : "Assure-toi que chaque route API backend appelle `auth()` / vérifie le token Clerk côté serveur.",
        attackScenario: u ? "Les instances Clerk de développement acceptent parfois des comptes de test simplifiés ou des redirections locales non durcies." : "Même avec Clerk côté frontend qui masque les pages, si une route `/api/...` oublie de vérifier la session côté serveur, un attaquant peut l'appeler directement sans être connecté.",
        evidence: `Clé publique détectée dans ${t.label}`,
        location: t.label,
        remediation: u ? "Passe aux clés Clerk Production (`pk_live_` / `sk_live_`) sur ton déploiement." : "Vérifie que toutes tes routes `/api/*` protégées valident `auth().userId` côté serveur.",
        aiPrompt: "Vérifie que toutes mes routes API backend vérifient l’utilisateur authentifié Clerk côté serveur (`auth().userId`) et que les clés de production sont utilisées."
      });
      break;
    }
  }
  if (!i) {
    const t = c.map((o) => ({
      label: o.label,
      match: o.text.match(
        /['"`](\/(?:swagger|api-docs|graphiql|playground|prisma-studio|_debug|__debug__))['"`]/i
      )
    })).find((o) => !!o.match);
    t != null && t.match && s.push({
      id: "cfg-exposed-dev-routes",
      ruleId: "CFG-005",
      title: `Route d'outil dev / documentation détectée (${t.match[1]})`,
      category: "config_leaks",
      severity: "medium",
      confidence: "medium",
      cwe: "CWE-489",
      owasp: "A05:2021 Security Misconfiguration",
      summary: `Une référence vers \`${t.match[1]}\` est présente dans le code client en production.`,
      impact: "Si cette interface (Swagger, GraphiQL, debug) est accessible sans authentification, elle expose toute la cartographie de ton API.",
      attackScenario: "1. Un visiteur repère la route `/swagger` ou `/graphiql` dans le code frontend et l'ouvre dans son navigateur.\n2. Il obtient la liste complète de tous les endpoints, paramètres attendus et parfois des boutons « Try it out » pour tester des requêtes directement.",
      evidence: `Route : ${t.match[1]} (dans ${t.label})`,
      location: t.label,
      remediation: "Désactive Swagger/GraphiQL/routes de debug en production ou protège-les par authentification admin.",
      aiPrompt: `Protège ou désactive la route ${t.match[1]} en production afin qu'elle ne soit pas accessible publiquement.`
    });
  }
  return s;
}
const X = /(sess|sid|session|token|jwt|auth|access|refresh|next-auth|sb-|supabase|__host|connect\.sid|phpsessid|jsessionid|csrf|xsrf|user|account)/i, U = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/, G = /(token|jwt|auth|session|access_token|refresh_token|secret|password|passwd|api_key|apikey|private|credit|card|cvv|supabase\.auth)/i;
function K(e, n) {
  const s = [], i = e.protocol === "https:";
  for (const t of n) {
    const o = X.test(t.name), u = U.test(t.valuePreview);
    (o || u) && !t.httpOnly && s.push({
      id: `cookie-no-httponly-${t.name}`,
      ruleId: "COOKIE-001",
      title: `Cookie sensible "${t.name}" sans attribut HttpOnly`,
      category: "cookies_storage",
      severity: u || /sess|auth|token|jwt|sid/i.test(t.name) ? "high" : "medium",
      confidence: "high",
      cwe: "CWE-1004",
      owasp: "A07:2021 Identification and Authentication Failures",
      summary: `Le cookie \`${t.name}\` est accessible via \`document.cookie\` en JavaScript car le flag \`HttpOnly\` est absent.`,
      impact: "En cas de faille XSS (ou script tiers compromis), un attaquant peut lire et voler ce cookie de session/token en une ligne de JS.",
      attackScenario: "1. Si un attaquant parvient à exécuter du JS sur ta page (XSS ou script tiers piraté), son code lit simplement `document.cookie`.\n2. Il envoie la valeur du cookie de session à son serveur et usurpe le compte de la victime sans connaître son mot de passe.",
      evidence: `Cookie: ${t.name} | Domain: ${t.domain} | HttpOnly: false | Secure: ${t.secure} | SameSite: ${t.sameSite}`,
      location: `Cookie "${t.name}"`,
      remediation: "Active `httpOnly: true` lors de la création de ce cookie côté serveur (sauf s’il s’agit strictement d’un cookie CSRF lu volontairement par le frontend).",
      codeExample: `Set-Cookie: ${t.name}=...; HttpOnly; Secure; SameSite=Lax; Path=/`,
      aiPrompt: `Configure le cookie "${t.name}" avec \`httpOnly: true\`, \`secure: true\` et \`sameSite: 'lax'\` côté serveur lors de l'authentification.`
    }), i && !t.secure && s.push({
      id: `cookie-no-secure-${t.name}`,
      ruleId: "COOKIE-002",
      title: `Cookie "${t.name}" sans attribut Secure sur un site HTTPS`,
      category: "cookies_storage",
      severity: o ? "high" : "medium",
      confidence: "high",
      cwe: "CWE-614",
      owasp: "A02:2021 Cryptographic Failures",
      summary: `Le cookie \`${t.name}\` n'a pas l'attribut \`Secure\`.`,
      impact: "Le navigateur peut envoyer ce cookie en clair sur une requête HTTP non chiffrée (interception réseau possible).",
      attackScenario: "1. Sur un Wi-Fi public, un attaquant incite le navigateur de la victime à charger une ressource HTTP sur ton domaine (ex: image ou lien `http://`).\n2. Sans flag `Secure`, le navigateur attache automatiquement le cookie de session à cette requête en clair, permettant à l'attaquant de l'intercepter.",
      evidence: `Cookie: ${t.name} | Secure: false | URL: ${e.origin}`,
      location: `Cookie "${t.name}"`,
      remediation: "Ajoute `secure: true` à la configuration de ce cookie en production.",
      aiPrompt: `Ajoute l'attribut \`secure: true\` sur le cookie "${t.name}" en production (HTTPS).`
    }), (t.sameSite === "no_restriction" || t.sameSite === "unspecified") && o && s.push({
      id: `cookie-weak-samesite-${t.name}`,
      ruleId: "COOKIE-003",
      title: `Cookie "${t.name}" avec SameSite faible (${t.sameSite})`,
      category: "cookies_storage",
      severity: t.sameSite === "no_restriction" ? "medium" : "low",
      confidence: "medium",
      cwe: "CWE-1275",
      owasp: "A01:2021 Broken Access Control",
      summary: `Le cookie \`${t.name}\` utilise \`SameSite=${t.sameSite}\`.`,
      impact: "Exposition accrue aux attaques CSRF (Cross-Site Request Forgery) si des requêtes modifiant des données ne vérient pas un token CSRF dédié.",
      attackScenario: "1. La victime est connectée sur ton site, puis visite un autre site contrôlé par l'attaquant.\n2. Ce site soumet automatiquement un formulaire caché vers ton endpoint (ex: changer l'email ou supprimer un élément).\n3. Avec `SameSite=None`, le navigateur joint automatiquement le cookie de session à la requête frauduleuse.",
      evidence: `Cookie: ${t.name} | SameSite: ${t.sameSite}`,
      location: `Cookie "${t.name}"`,
      remediation: "Utilise `SameSite=Lax` (ou `Strict`) sauf besoin explicite d’authentification cross-site (OAuth/iframe tiers).",
      aiPrompt: `Définis \`sameSite: 'lax'\` (ou 'strict') pour le cookie "${t.name}" afin de limiter les risques CSRF.`
    }), o && t.domain.startsWith(".") && s.push({
      id: `cookie-broad-domain-${t.name}`,
      ruleId: "COOKIE-004",
      title: `Cookie sensible "${t.name}" partagé sur tous les sous-domaines (${t.domain})`,
      category: "cookies_storage",
      severity: "low",
      confidence: "high",
      cwe: "CWE-1004",
      owasp: "A05:2021 Security Misconfiguration",
      summary: `Le cookie \`${t.name}\` définit \`Domain=${t.domain}\`.`,
      impact: "Tout sous-domaine (ex: blog, staging, docs) peut lire ou écraser ce cookie.",
      attackScenario: "Si un ancien sous-domaine oublié (`test.tonsite.com` ou un blog WordPress) présente une faille ou pointe vers un service abandonné, l'attaquant peut y lire ou forger des cookies valides pour ton application principale.",
      evidence: `Cookie: ${t.name} | Domain: ${t.domain}`,
      location: `Cookie "${t.name}"`,
      remediation: "Omets l'attribut `Domain` (host-only cookie) si le cookie n'a pas besoin d'être partagé entre sous-domaines.",
      aiPrompt: `Retire l'attribut Domain large (${t.domain}) sur le cookie "${t.name}" pour le restreindre à l'hôte exact.`
    });
  }
  const r = [], c = [];
  for (const t of e.storageEntries) {
    const o = U.test(t.rawValue), u = G.test(t.key);
    o ? r.push(`${t.storageType}["${t.key}"]`) : u && t.rawValue.length > 8 && c.push(`${t.storageType}["${t.key}"]`);
  }
  return r.length > 0 && s.push({
    id: "storage-jwt-exposed",
    ruleId: "STOR-001",
    title: `Token JWT stocké dans le Web Storage (${r.length} entrée(s))`,
    category: "cookies_storage",
    severity: "high",
    confidence: "high",
    cwe: "CWE-922",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: `Un ou plusieurs JWT sont stockés dans \`localStorage\` / \`sessionStorage\` (${r.slice(0, 4).join(", ")}).`,
    impact: "Contrairement aux cookies `HttpOnly`, tout code JavaScript exécuté sur la page (y compris via une faille XSS ou une dépendance npm/CDN compromise) peut lire `localStorage` et voler la session utilisateur.",
    attackScenario: "1. Tout script exécuté sur la page a un accès complet à `localStorage`.\n2. En cas de faille XSS ou d'une extension/librairie tierce compromise, le script lit la clé JWT en 1 appel et la transmet à l'attaquant, qui garde un accès permanent au compte tant que le token est valide.",
    evidence: `Clés détectées : ${r.join(", ")}`,
    location: r[0],
    remediation: "Privilégie des cookies `HttpOnly; Secure; SameSite=Lax` gérés côté serveur (ou BFF) plutôt que de stocker les tokens d’authentification dans `localStorage`.",
    aiPrompt: `Migre le stockage de mes tokens d'authentification (${r.join(", ")}) hors de localStorage/sessionStorage vers des cookies HttpOnly, Secure et SameSite=Lax gérés côté serveur.`
  }), c.length > 0 && s.push({
    id: "storage-sensitive-keys",
    ruleId: "STOR-002",
    title: "Données ou clés sensibles potentiellement stockées en localStorage/sessionStorage",
    category: "cookies_storage",
    severity: "medium",
    confidence: "medium",
    cwe: "CWE-922",
    owasp: "A04:2021 Insecure Design",
    summary: `Des clés nommées de façon sensible ont été trouvées dans le stockage navigateur : ${c.slice(0, 5).join(", ")}.`,
    impact: "Ces données persistent en clair sur le poste client et sont lisibles par tout script JavaScript sur la même origine.",
    attackScenario: `1. Sur un ordinateur partagé ou via un script XSS, n'importe qui peut ouvrir DevTools -> Application -> Local Storage et lire ces valeurs en clair.
2. Elles restent stockées même après la fermeture de l'onglet ou du navigateur.`,
    evidence: `Clés : ${c.join(", ")}`,
    location: c[0],
    remediation: "Vérifie qu'aucun secret serveur, mot de passe ou donnée critique n'est persisté dans `localStorage`/`sessionStorage`.",
    aiPrompt: `Audite l'utilisation de localStorage/sessionStorage pour les clés (${c.join(", ")}) et supprime tout secret ou donnée sensible qui devrait rester côté serveur.`
  }), s;
}
function E(e, n, s, i) {
  const r = Math.max(0, Math.min(n, e.length));
  let c = 1, t = -1;
  for (let h = 0; h < r; h++)
    e.charCodeAt(h) === 10 && (c++, t = h);
  const o = r - t, u = Math.max(0, r - 65), p = Math.min(e.length, r + s + 75), a = e.slice(u, r), d = i ?? e.slice(r, r + s), l = e.slice(r + s, p), f = `${u > 0 ? "…" : ""}${a}${d}${l}${p < e.length ? "…" : ""}`.replace(/\s+/g, " ").trim();
  return { line: c, column: o, snippet: f };
}
function Z(e) {
  if (!e) return 0;
  const n = /* @__PURE__ */ new Map();
  for (let r = 0; r < e.length; r++) {
    const c = e[r];
    n.set(c, (n.get(c) ?? 0) + 1);
  }
  let s = 0;
  const i = e.length;
  for (const r of n.values()) {
    const c = r / i;
    s -= c * Math.log2(c);
  }
  return s;
}
const Y = /^(?:your[_-]|example|placeholder|changeme|replace[_-]|dummy|test[_-]?key|xxxx|0000|1234|undefined|null|process\.env)/i;
function Q(e) {
  return !!(e.length < 16 || Y.test(e) || /^(.)\1{6,}$/.test(e) || /^https?:\/\//i.test(e) || /\s/.test(e) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(e));
}
function ee(e) {
  return e === "localhost" || e === "127.0.0.1" || e === "[::1]" || e.endsWith(".local");
}
const te = [
  {
    ruleId: "DOM-001",
    title: "Utilisation de eval() ou new Function() détectée dans le JS",
    severity: "high",
    confidence: "high",
    regex: /\b(?:eval\s*\(|new\s+Function\s*\()/,
    cwe: "CWE-95",
    owasp: "A03:2021 Injection",
    summary: "Le code JavaScript chargé utilise `eval()` ou `new Function()`, qui exécute des chaînes de caractères comme du code.",
    impact: "Si une entrée utilisateur ou donnée externe atteint cette fonction, cela crée une faille XSS critique et empêche une CSP stricte.",
    attackScenario: "1. Une donnée contrôlée par l'utilisateur (ex: paramètre d'URL, réponse API, champ formulaire) est passée à `eval()` ou `new Function()`.\n2. Le navigateur interprète ce texte comme du code JavaScript exécutable avec les mêmes droits que ton propre code (accès aux cookies non-HttpOnly, au DOM et aux requêtes authentifiées).",
    remediation: "Remplace `eval()` / `new Function()` par `JSON.parse()` ou une logique structurée sans exécution dynamique de code.",
    aiPrompt: "Recherche et remplace toutes les utilisations de `eval()` et `new Function()` dans mon code par des alternatives sûres (ex: `JSON.parse()`)."
  },
  {
    ruleId: "DOM-002",
    title: "Injection DOM potentielle via innerHTML / outerHTML / insertAdjacentHTML / document.write",
    severity: "medium",
    confidence: "medium",
    regex: /(?:\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|createContextualFragment\s*\()/,
    cwe: "CWE-79",
    owasp: "A03:2021 Injection",
    summary: "Des sinks DOM HTML bruts (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`) ont été repérés.",
    impact: "Si du contenu non échappé (URL, API, input utilisateur) est inséré via ces sinks, un attaquant peut exécuter du JS (DOM XSS).",
    attackScenario: "1. Un utilisateur enregistre un texte contenant des balises HTML (ex: dans un nom de profil, commentaire ou paramètre de recherche).\n2. Lorsque `innerHTML` insère ce texte sans nettoyage préalable, le navigateur interprète les balises et exécute des gestionnaires d'événements JS dans la session des autres visiteurs.",
    remediation: "Utilise `textContent` / `innerText` pour le texte brut, ou assainis systématiquement le HTML avec `DOMPurify.sanitize()` avant insertion.",
    codeExample: `// À éviter :
el.innerHTML = userInput;
// Sûr :
el.textContent = userInput;
// Ou si HTML requis :
el.innerHTML = DOMPurify.sanitize(userHtml);`,
    aiPrompt: "Remplace les assignations `innerHTML` / `insertAdjacentHTML` / `document.write` par `textContent` (ou assainis avec `DOMPurify.sanitize()`) pour prévenir le XSS DOM."
  },
  {
    ruleId: "DOM-003",
    title: "Rendu HTML brut détecté (dangerouslySetInnerHTML / v-html / bypassSecurityTrust)",
    severity: "medium",
    confidence: "high",
    regex: /\b(?:dangerouslySetInnerHTML|v-html|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl))\b/,
    cwe: "CWE-79",
    owasp: "A03:2021 Injection",
    summary: "Le code contourne l’échappement automatique du framework (`dangerouslySetInnerHTML`, `v-html` ou Angular `bypassSecurityTrust*`).",
    impact: "Sans sanitisation stricte (DOMPurify), toute donnée utilisateur ou tiers affichée ainsi déclenche une faille XSS.",
    attackScenario: "1. React/Vue protège par défaut en échappant le texte, mais `dangerouslySetInnerHTML` / `v-html` désactive cette barrière.\n2. Si tu affiches du Markdown converti en HTML ou un texte issu d'une base de données/API tierce, un attaquant peut y glisser du HTML actif exécuté chez tous les lecteurs de la page.",
    remediation: "Assainis toute chaîne passée à ces propriétés avec `DOMPurify.sanitize()` ou utilise du JSX/Markdown sécurisé.",
    aiPrompt: "Vérifie chaque `dangerouslySetInnerHTML` / `v-html` de mon projet : remplace-les par du JSX sûr ou protège-les systématiquement avec `DOMPurify.sanitize()`."
  },
  {
    ruleId: "DOM-004",
    title: 'postMessage avec origine wildcard "*" détecté',
    severity: "medium",
    confidence: "high",
    regex: /\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)/,
    cwe: "CWE-345",
    owasp: "A01:2021 Broken Access Control",
    summary: 'Un appel `.postMessage(..., "*")` envoie des messages sans spécifier l’origine cible.',
    impact: "Un site tiers intégrant la page ou ouvrant une fenêtre peut intercepter le message.",
    attackScenario: "1. Ta page envoie des données (état utilisateur, tokens ou événements internes) via `postMessage(data, '*')`.\n2. Le joker `'*'` autorise n'importe quel domaine parent (iframe) ou fenêtre enfant à recevoir le message et lire son contenu.",
    remediation: 'Spécifie toujours l’origine exacte en second argument de `postMessage(data, "https://ton-domaine.com")`.',
    aiPrompt: "Remplace le targetOrigin `'*'` dans `postMessage` par l'origine exacte attendue et vérifie `event.origin` dans les écouteurs `message`."
  },
  {
    ruleId: "DOM-005",
    title: 'Écouteur window.addEventListener("message") détecté (vérifier event.origin)',
    severity: "low",
    confidence: "low",
    regex: /addEventListener\s*\(\s*['"]message['"]/,
    cwe: "CWE-346",
    owasp: "A01:2021 Broken Access Control",
    summary: "Un écouteur d’événements `message` (`postMessage`) est présent dans le code client.",
    impact: "Si le gestionnaire ne vérifie pas strictement `event.origin` contre une liste blanche, n'importe quelle fenêtre externe peut lui envoyer des commandes.",
    attackScenario: "1. Un site malveillant ouvre ton application dans une `<iframe>` ou popup.\n2. Il envoie un message forgé via `postMessage(...)`.\n3. Sans contrôle strict de `event.origin`, ton écouteur traite ce message comme légitime (ex: modification d'état, navigation ou injection dans le DOM).",
    remediation: 'Ajoute `if (event.origin !== "https://ton-domaine.com") return;` au tout début du handler.',
    aiPrompt: "Vérifie tous mes `addEventListener('message', ...)` pour t'assurer qu'ils valident strictement `event.origin` avant de traiter `event.data`."
  },
  {
    ruleId: "DOM-009",
    title: "Pattern de Prototype Pollution potentiel (__proto__ / constructor.prototype)",
    severity: "medium",
    confidence: "low",
    regex: /\b(?:__proto__|constructor\s*\.\s*prototype)\b/,
    cwe: "CWE-1321",
    owasp: "A03:2021 Injection",
    summary: "Des références à `__proto__` ou `constructor.prototype` sont présentes dans le code client.",
    impact: "Dans des fonctions de fusion d’objets (deep merge / query parsing), la pollution de prototype peut altérer la logique applicative ou permettre du DOM XSS via gadgets.",
    attackScenario: "1. Un objet JSON ou des paramètres d'URL contenant une clé `__proto__` sont fusionnés naïvement dans un objet JS.\n2. Cette clé modifie `Object.prototype` pour toute la page.\n3. Des propriétés par défaut (`isAdmin`, options de templates, attributs HTML) prennent soudainement une valeur injectée par l'attaquant.",
    remediation: "Utilise `Object.create(null)` ou `Map`, filtre les clés `__proto__`, `constructor`, `prototype` lors du parsing d’entrées externes et mets à jour tes librairies utilitaires.",
    aiPrompt: "Vérifie les manipulations d’objets/merges dans mon code pour bloquer les clés `__proto__`, `constructor` et `prototype`."
  },
  {
    ruleId: "DOM-010",
    title: "Redirection client potentiellement pilotée par l’URL (Open Redirect)",
    severity: "medium",
    confidence: "low",
    regex: /(?:location\.href\s*=|location\.replace\s*\(|location\.assign\s*\(|window\.open\s*\()[^\n;]{0,90}(?:location\.search|location\.hash|URLSearchParams|getParam|redirect|next|returnUrl)/i,
    cwe: "CWE-601",
    owasp: "A01:2021 Broken Access Control",
    summary: "Une redirection JavaScript semble utiliser un paramètre d’URL (`search`, `hash`, `redirect`, `next`, `returnUrl`).",
    impact: "Si l’URL cible n’est pas validée (ex: commence par `/` et non `//` ou domaine externe), un attaquant peut rediriger tes utilisateurs vers un site de phishing après connexion.",
    attackScenario: "1. L'attaquant envoie un lien légitime vers ton site contenant `?redirect=https://site-phishing.com`.\n2. La victime reconnaît ton vrai domaine et se rassure.\n3. Après chargement ou connexion, ton script redirige automatiquement la victime vers le faux site de phishing pour lui voler ses identifiants.",
    remediation: 'Valide toute URL de redirection pour n’accepter que des chemins relatifs commençant par `/` (ex: `url.startsWith("/") && !url.startsWith("//")`) ou des origines de confiance.',
    codeExample: "const safeNext = nextUrl.startsWith('/') && !nextUrl.startsWith('//') ? nextUrl : '/';",
    aiPrompt: "Sécurise toutes les redirections utilisant des paramètres URL (`redirect`, `next`, `returnUrl`) en vérifiant que la cible reste sur la même origine ou un chemin relatif sûr."
  },
  {
    ruleId: "DOM-011",
    title: "WebSocket non chiffré (ws://) détecté en production",
    severity: "high",
    confidence: "high",
    regex: /['"`]ws:\/\/(?!localhost\b|127\.0\.0\.1\b)[^'"`\s]+['"`]/i,
    cwe: "CWE-319",
    owasp: "A02:2021 Cryptographic Failures",
    summary: "Une connexion WebSocket en clair (`ws://`) vers un hôte distant a été détectée.",
    impact: "Le trafic WebSocket peut être intercepté ou injecté en clair sur le réseau (et sera bloqué sur les pages HTTPS).",
    attackScenario: "Sur un réseau public (Wi-Fi, café, hôtel), toute personne écoutant le trafic réseau lit en clair tous les messages temps réel (chat, notifications, tokens) échangés sur `ws://`.",
    remediation: "Utilise exclusivement `wss://` (WebSocket Secure).",
    aiPrompt: "Remplace toutes les URLs WebSocket `ws://` par `wss://`."
  },
  {
    ruleId: "CFG-004",
    title: "URL de développement (localhost / 127.0.0.1) laissée dans le bundle production",
    severity: "low",
    confidence: "medium",
    regex: /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d{2,5})?(?:\/[^\s"'`]*)?/i,
    cwe: "CWE-489",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Une URL pointant vers `localhost` ou `127.0.0.1` est encore codée en dur dans un bundle servi en production.",
    impact: "Peut casser des fonctionnalités ou révéler l’architecture/ports internes de développement (et exposer à des requêtes locales imprévues).",
    attackScenario: `1. Révèle les ports et URLs d'API locales utilisés pendant le développement.
2. Si l'utilisateur lance un service local sur ce même port, le site en production tentera de communiquer avec son poste local.`,
    remediation: "Utilise des variables d’environnement dédiées à la production sans fallback `localhost` en build prod.",
    aiPrompt: "Supprime les URLs `localhost` / `127.0.0.1` codées en dur dans mes bundles client en production et configure les URLs d’API via variables d’environnement.",
    prodOnly: !0
  }
], ie = [
  {
    kind: "graphql",
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/[a-zA-Z0-9_/-]*graphql[a-zA-Z0-9_/-]*)['"`]/gi
  },
  {
    kind: "websocket",
    regex: /['"`](wss?:\/\/[^'"`\s]{4,120})['"`]/gi
  },
  {
    kind: "docs",
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/(?:swagger|openapi(?:\.json|\.ya?ml)?|api-docs|redoc)[^'"`\s]{0,40})['"`]/gi
  },
  {
    kind: "api",
    regex: /['"`]((?:https?:\/\/[^'"`\s]+)?\/(?:api|v1|v2|v3|trpc|rpc|rest|auth)\/[a-zA-Z0-9_./:-]{2,90})['"`]/gi
  }
];
function ne(e) {
  const n = /* @__PURE__ */ new Map(), s = [
    { label: "HTML Document", content: e.htmlSample }
  ];
  e.scripts.forEach((i, r) => {
    i.contentSample && s.push({
      label: i.src || `Script inline #${r + 1}`,
      content: i.contentSample
    });
  });
  for (const i of s)
    for (const { kind: r, regex: c } of ie) {
      c.lastIndex = 0;
      let t;
      for (; (t = c.exec(i.content)) !== null; ) {
        const o = t[1];
        if (!o || o.length > 140 || /\.(?:png|jpg|jpeg|svg|css|woff2?|ico|webp)$/i.test(o))
          continue;
        const u = `${r}:${o}`;
        if (n.has(u) || n.set(u, { endpoint: o, kind: r, source: i.label }), n.size >= 80)
          return Array.from(n.values());
      }
    }
  return Array.from(n.values());
}
function se(e) {
  const n = [], s = e.protocol === "https:", i = ee(e.hostname);
  if (!s && !i && e.protocol === "http:" && n.push({
    id: "trans-plain-http",
    ruleId: "TRANS-001",
    title: "Site servi en HTTP non chiffré (sans TLS/HTTPS)",
    category: "transport_cors",
    severity: "critical",
    confidence: "high",
    cwe: "CWE-319",
    owasp: "A02:2021 Cryptographic Failures",
    summary: `Le site est accessible en HTTP clair (${e.origin}).`,
    impact: "Toutes les requêtes, mots de passe, cookies et données saisies circulent en clair et peuvent être interceptés ou modifiés sur le réseau (Man-in-the-Middle).",
    attackScenario: `1. Un utilisateur se connecte sur un réseau Wi-Fi public ou d'entreprise.
2. Toute personne sur ce réseau peut écouter les paquets HTTP et lire en clair ses identifiants, ou injecter du code JavaScript dans la page avant qu'elle n'arrive au navigateur.`,
    evidence: `Protocole détecté : ${e.protocol} sur ${e.hostname}`,
    remediation: "Active HTTPS avec redirection automatique HTTP -> HTTPS (gratuit via Vercel, Netlify, Cloudflare ou Let’s Encrypt).",
    aiPrompt: "Configure mon déploiement pour forcer HTTPS et rediriger automatiquement tout trafic HTTP vers HTTPS."
  }), e.mixedContent.length > 0) {
    const a = e.mixedContent.filter(
      (l) => ["script", "iframe", "link", "form"].includes(l.tag)
    ), d = e.mixedContent.filter(
      (l) => !["script", "iframe", "link", "form"].includes(l.tag)
    );
    a.length > 0 && n.push({
      id: "trans-mixed-active",
      ruleId: "TRANS-002",
      title: `Mixed Content actif détecté (${a.length} ressource(s) HTTP sur page HTTPS)`,
      category: "transport_cors",
      severity: "high",
      confidence: "high",
      cwe: "CWE-311",
      owasp: "A02:2021 Cryptographic Failures",
      highlightTarget: "mixed-content",
      summary: "Des scripts, feuilles de style, iframes ou formulaires sont chargés en `http://` depuis une page `https://`.",
      impact: "Un attaquant réseau peut altérer ces ressources actives et prendre le contrôle complet de la page.",
      attackScenario: "1. Même si ta page est en HTTPS, un `<script>` ou `<iframe>` chargé en `http://` n'est pas chiffré.\n2. Sur un réseau non sécurisé, un attaquant intercepte la réponse de ce script HTTP et y ajoute du code malveillant qui s'exécute avec tous les droits sur ta page HTTPS.",
      evidence: a.slice(0, 6).map((l) => `<${l.tag}> ${l.url}`).join(`
`),
      remediation: "Passe toutes les URLs en `https://` et ajoute `upgrade-insecure-requests` dans ta CSP.",
      aiPrompt: "Remplace toutes les URLs `http://` par `https://` dans mes balises script, link, iframe et form, et ajoute `upgrade-insecure-requests` dans ma CSP."
    }), d.length > 0 && n.push({
      id: "trans-mixed-passive",
      ruleId: "TRANS-003",
      title: `Mixed Content passif détecté (${d.length} média(s) HTTP)`,
      category: "transport_cors",
      severity: "medium",
      confidence: "high",
      cwe: "CWE-311",
      owasp: "A02:2021 Cryptographic Failures",
      highlightTarget: "mixed-content",
      summary: "Des images ou médias sont chargés en `http://` sur une page `https://`.",
      impact: "Dégrade la sécurité TLS de la page et déclenche des avertissements navigateur.",
      attackScenario: "Un attaquant sur le même réseau peut remplacer l'image ou la vidéo HTTP à la volée (contenu trompeur ou suivi IP), et le navigateur retire l'indicateur de connexion sécurisée.",
      evidence: d.slice(0, 6).map((l) => `<${l.tag}> ${l.url}`).join(`
`),
      remediation: "Remplace ces URLs médias `http://` par `https://`.",
      aiPrompt: "Mets à jour toutes les URLs d’images/médias `http://` vers `https://`."
    });
  }
  for (const a of e.forms)
    a.hasPasswordField && !s && !i && n.push({
      id: `form-pw-http-${a.selector}`,
      ruleId: "FORM-001",
      title: "Formulaire avec mot de passe sur une page non-HTTPS",
      category: "transport_cors",
      severity: "critical",
      confidence: "high",
      cwe: "CWE-319",
      owasp: "A02:2021 Cryptographic Failures",
      highlightTarget: "insecure-forms",
      summary: `Le formulaire ${a.selector} contient un champ mot de passe sur HTTP.`,
      impact: "Les mots de passe saisis sont transmis en clair sur le réseau.",
      attackScenario: "Au moment où l'utilisateur valide le formulaire, son navigateur envoie le mot de passe en texte brut sur le réseau, lisible par tout équipement intermédiaire.",
      evidence: `Formulaire: ${a.selector} | Action: ${a.action}`,
      location: a.selector,
      remediation: "Passe le site entier en HTTPS avant toute collecte de mot de passe.",
      aiPrompt: "Active HTTPS pour toutes les pages contenant des formulaires de connexion/inscription."
    }), a.isInsecureHttpAction && n.push({
      id: `form-insecure-action-${a.selector}`,
      ruleId: "FORM-002",
      title: `Formulaire soumettant ses données vers http:// (${a.selector})`,
      category: "transport_cors",
      severity: "high",
      confidence: "high",
      cwe: "CWE-319",
      owasp: "A02:2021 Cryptographic Failures",
      highlightTarget: "insecure-forms",
      summary: "L'attribut `action` du formulaire pointe vers une URL non chiffrée.",
      impact: "Les données saisies dans le formulaire seront envoyées en clair.",
      attackScenario: "L'utilisateur pense être protégé par le cadenas HTTPS de la page, mais dès qu'il clique sur Envoyer, les champs du formulaire partent vers une adresse `http://` non chiffrée.",
      evidence: `${a.selector} -> action="${a.action}"`,
      location: a.selector,
      remediation: "Change l’URL `action` vers `https://` ou un chemin relatif `/...`.",
      aiPrompt: `Corrige l'attribut action du formulaire ${a.selector} pour utiliser HTTPS ou un chemin relatif.`
    }), a.method === "POST" && !a.hasHiddenTokenField && n.push({
      id: `form-no-csrf-${a.selector}`,
      ruleId: "FORM-003",
      title: `Formulaire POST sans champ token CSRF visible (${a.selector})`,
      category: "dom_xss",
      severity: "low",
      confidence: "low",
      cwe: "CWE-352",
      owasp: "A01:2021 Broken Access Control",
      highlightTarget: "csrf-forms",
      summary: `Le formulaire POST \`${a.selector}\` ne contient pas de champ caché CSRF (\`csrf\`, \`_token\`, \`nonce\`).`,
      impact: "Si l'action repose sur des cookies de session sans `SameSite=Strict/Lax` ni en-tête personnalisé vérifié côté serveur, elle peut être exposée au CSRF.",
      attackScenario: "Un site tiers peut héberger un formulaire caché pointant vers cette même URL `action` et le soumettre automatiquement lorsque la victime visite ce site tiers.",
      evidence: `${a.selector} | method=${a.method} | action=${a.action}`,
      location: a.selector,
      remediation: "Vérifie que ton endpoint backend valide un token CSRF ou que ton authentification passe par `Authorization: Bearer` / Server Actions avec vérification Origin.",
      aiPrompt: `Vérifie la protection CSRF sur le formulaire ${a.selector} (action: ${a.action}) et ajoute un token CSRF ou une vérification Origin côté serveur si nécessaire.`
    });
  e.unsafeTargetBlankLinks.length > 0 && n.push({
    id: "dom-reverse-tabnabbing",
    ruleId: "DOM-006",
    title: `${e.unsafeTargetBlankLinks.length} lien(s) externe(s) target="_blank" sans rel="noopener"`,
    category: "dom_xss",
    severity: "low",
    confidence: "high",
    cwe: "CWE-1022",
    owasp: "A05:2021 Security Misconfiguration",
    highlightTarget: "tabnabbing",
    summary: 'Des liens externes s’ouvrant dans un nouvel onglet (`target="_blank"`) n’ont pas `rel="noopener noreferrer"`.',
    impact: "La page ouverte peut accéder à `window.opener` dans certains contextes et rediriger l’onglet d’origine vers du phishing.",
    attackScenario: "1. L'utilisateur clique sur un lien externe `target=\"_blank\"`.\n2. Sur les navigateurs/contextes sans `noopener` implicite, le nouvel onglet utilise `window.opener.location` pour remplacer ton site en arrière-plan par une fausse page de connexion.\n3. Lorsque l'utilisateur revient sur son premier onglet, il croit être déconnecté et saisit ses identifiants sur le faux site.",
    evidence: e.unsafeTargetBlankLinks.slice(0, 6).map((a) => `<a href="${a.href}" rel="${a.rel}">`).join(`
`),
    remediation: 'Ajoute systématiquement `rel="noopener noreferrer"` sur tous les liens `<a target="_blank">`.',
    codeExample: '<a href="https://example.com" target="_blank" rel="noopener noreferrer">Lien</a>',
    aiPrompt: 'Ajoute `rel="noopener noreferrer"` sur toutes les balises `<a>` ayant `target="_blank"` dans mon projet.'
  });
  const r = e.scripts.filter(
    (a) => a.isCrossOrigin && !a.hasIntegrity && a.src
  ), c = r.length + e.stylesheetsWithoutSri.length;
  c > 0 && n.push({
    id: "dom-missing-sri",
    ruleId: "DOM-007",
    title: `Subresource Integrity (SRI) absent sur ${c} ressource(s) externe(s)`,
    category: "supply_chain",
    severity: r.length > 0 ? "medium" : "low",
    confidence: "high",
    cwe: "CWE-353",
    owasp: "A08:2021 Software and Data Integrity Failures",
    summary: 'Des scripts ou feuilles de style chargés depuis des CDN/domaines tiers n’ont pas d’attribut `integrity="sha384-..."`.',
    impact: "Si le CDN tiers est compromis (supply-chain attack), un code malveillant sera exécuté directement sur ton site.",
    attackScenario: "1. Ton site charge un script depuis un CDN public sans vérifier son empreinte cryptographique (`integrity`).\n2. Si des attaquants compromettent ce CDN ou le compte du mainteneur du paquet, tous tes visiteurs exécutent automatiquement le script modifié (vol de formulaires/cartes bancaires, Magecart).",
    evidence: [
      ...r.slice(0, 5).map((a) => `script: ${a.src}`),
      ...e.stylesheetsWithoutSri.slice(0, 4).map((a) => `css: ${a}`)
    ].join(`
`),
    remediation: 'Ajoute les attributs `integrity="sha384-..."` et `crossorigin="anonymous"` sur les ressources CDN statiques, ou bundle-les localement via npm.',
    aiPrompt: 'Ajoute des attributs SRI (`integrity` + `crossorigin="anonymous"`) sur mes scripts/styles CDN externes statiques, ou bundle-les localement via npm.'
  });
  const t = e.iframes.filter((a) => !a.hasSandbox);
  t.length > 0 && n.push({
    id: "dom-unsandboxed-iframes",
    ruleId: "DOM-008",
    title: `${t.length} <iframe> sans attribut sandbox`,
    category: "dom_xss",
    severity: "medium",
    confidence: "high",
    cwe: "CWE-1021",
    owasp: "A05:2021 Security Misconfiguration",
    highlightTarget: "unsandboxed-iframes",
    summary: "Une ou plusieurs balises `<iframe>` n’utilisent pas l’attribut `sandbox` pour limiter leurs capacités.",
    impact: "Une iframe tierce non sandboxée peut tenter des redirections top-level, popups ou soumissions de formulaires.",
    attackScenario: "Si le contenu affiché dans l'iframe est compromis, il peut déclencher des fenêtres popups intempestives, accéder aux capteurs ou rediriger la fenêtre parente sans restriction `sandbox`.",
    evidence: t.slice(0, 5).map((a) => `<iframe src="${a.src}">`).join(`
`),
    remediation: "Ajoute l’attribut `sandbox` avec uniquement les permissions minimales nécessaires.",
    aiPrompt: "Ajoute un attribut `sandbox` restrictif sur toutes mes balises `<iframe>` selon le principe du moindre privilège."
  });
  const o = e.scripts.filter((a) => a.sourceMapUrl);
  if (o.length > 0) {
    const a = o.filter(
      (m) => {
        var f;
        return (f = m.sourceMapVerified) == null ? void 0 : f.hasSourcesContent;
      }
    ), d = a.reduce(
      (m, f) => {
        var h;
        return m + (((h = f.sourceMapVerified) == null ? void 0 : h.sourcesCount) ?? 0);
      },
      0
    ), l = a.flatMap((m) => {
      var f;
      return ((f = m.sourceMapVerified) == null ? void 0 : f.sourcesPreview) ?? [];
    }).slice(0, 6);
    n.push({
      id: "cfg-exposed-sourcemaps",
      ruleId: "CFG-001",
      title: a.length > 0 ? `CRITIQUE/CONFIG : Code source complet exposé via Source Maps (${d} fichiers)` : `Source Maps JavaScript exposées (${o.length} fichier(s))`,
      category: "config_leaks",
      severity: i ? "info" : a.length > 0 ? "high" : "medium",
      confidence: "high",
      cwe: "CWE-540",
      owasp: "A05:2021 Security Misconfiguration",
      summary: a.length > 0 ? `${a.length} fichier(s) .js.map sont accessibles en HTTP 200 et embarquent \`sourcesContent\` (${d} fichiers TypeScript/React originaux lisibles en clair).` : "Les fichiers JS chargés contiennent une directive `sourceMappingURL`, permettant de reconstruire le code source original.",
      impact: "Permet à n’importe qui de télécharger ton code source original (composants, logique métier, commentaires, routes internes).",
      attackScenario: "1. Un attaquant lit l'URL `.js.map` à la fin de ton bundle JS.\n2. Il télécharge le fichier JSON qui contient le dossier `src/` d'origine lisible ligne par ligne (avec noms de variables et commentaires).\n3. Il repère beaucoup plus vite les endpoints cachés, failles de logique ou secrets oubliés.",
      evidence: [
        ...o.slice(0, 4).map((m) => `${m.src || "inline"} -> ${m.sourceMapUrl}`),
        ...l.length > 0 ? [`Fichiers sources exposés : ${l.join(", ")}`] : []
      ].join(`
`),
      remediation: "Désactive les source maps publiques en production (Vite: `build.sourcemap: false` ou `hidden`, Next.js: `productionBrowserSourceMaps: false`).",
      codeExample: `// vite.config.ts
build: { sourcemap: false }`,
      aiPrompt: "Désactive la génération de source maps publiques en production dans ma configuration Vite / Next.js / Webpack."
    });
  }
  for (const a of te) {
    if (a.prodOnly && i) continue;
    const d = [];
    let l = null;
    for (let m = 0; m < e.scripts.length; m++) {
      const f = e.scripts[m];
      if (!f.contentSample) continue;
      const h = a.regex.exec(f.contentSample);
      if (h) {
        const A = f.src || `Script inline #${m + 1}`;
        d.push(A), l || (l = E(f.contentSample, h.index, h[0].length));
      }
    }
    d.length > 0 && n.push({
      id: `js-sink-${a.ruleId.toLowerCase()}`,
      ruleId: a.ruleId,
      title: a.title,
      category: a.ruleId.startsWith("CFG") ? "config_leaks" : a.ruleId === "DOM-011" ? "transport_cors" : "dom_xss",
      severity: a.severity,
      confidence: a.confidence,
      cwe: a.cwe,
      owasp: a.owasp,
      summary: a.summary,
      impact: a.impact,
      attackScenario: a.attackScenario,
      evidence: `Détecté dans (${d.length} script(s)) :
${d.slice(0, 4).join(`
`)}`,
      location: d[0],
      line: l == null ? void 0 : l.line,
      column: l == null ? void 0 : l.column,
      codeSnippet: l == null ? void 0 : l.snippet,
      remediation: a.remediation,
      codeExample: a.codeExample,
      aiPrompt: a.aiPrompt
    });
  }
  const u = e.htmlComments.filter(
    (a) => /(password|passwd|secret|token|api[_-]?key|todo|fixme|hack|admin|debug|cred)/i.test(
      a
    )
  );
  u.length > 0 && n.push({
    id: "cfg-suspicious-comments",
    ruleId: "CFG-002",
    title: `${u.length} commentaire(s) HTML sensibles ou de debug détecté(s)`,
    category: "config_leaks",
    severity: "low",
    confidence: "medium",
    cwe: "CWE-615",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Des commentaires HTML contiennent des mots-clés sensibles (TODO, FIXME, password, token, admin, debug).",
    impact: "Les commentaires HTML sont visibles dans le code source et peuvent révéler des pistes internes.",
    attackScenario: "Lors de la phase de reconnaissance, un attaquant inspecte le code HTML brut (`Ctrl+U`) à la recherche de `TODO`, `admin`, `password` ou d'URLs d'API cachées laissées en commentaire.",
    evidence: u.slice(0, 4).map((a) => `<!-- ${a.slice(0, 120)} -->`).join(`
`),
    remediation: "Supprime les commentaires internes/debug du HTML en production.",
    aiPrompt: "Nettoie tous les commentaires HTML/JSX sensibles ou TODO de debug avant le build de production."
  });
  const p = [
    { name: "#__NEXT_DATA__", data: e.globalHints.nextDataSample },
    { name: "#__NUXT_DATA__", data: e.globalHints.nuxtDataSample }
  ];
  for (const a of p) {
    if (!a.data) continue;
    const d = a.data.match(
      /"(?:password|passwordHash|hashedPassword|secret|privateKey|apiKey|resetToken|stripeCustomerId|ssn|phoneNumber|salt)"\s*:/gi
    );
    if (d && d.length > 0) {
      const l = Array.from(new Set(d));
      n.push({
        id: `cfg-ssr-leak-${a.name}`,
        ruleId: "CFG-003",
        title: `Données sensibles sérialisées dans ${a.name} (${l.length} champ(s))`,
        category: "config_leaks",
        severity: "high",
        confidence: "high",
        cwe: "CWE-200",
        owasp: "A01:2021 Broken Access Control",
        summary: `Le payload SSR \`${a.name}\` embarqué dans le HTML contient des noms de champs sensibles.`,
        impact: "Tout ce qui est retourné par le serveur aux composants clients est lisible en clair dans le DOM.",
        attackScenario: `1. Même si ta page n'affiche que le prénom de l'utilisateur, le serveur a transmis l'objet complet dans la balise \`<script id="__NEXT_DATA__">\`.
2. N'importe quel visiteur ouvre les DevTools, inspecte ce JSON et récupère les champs privés (hashes, tokens, identifiants internes).`,
        evidence: `Champs repérés : ${l.slice(0, 6).join(", ")}`,
        location: a.name,
        remediation: "Filtre strictement les objets retournés par le serveur (DTO / `select` explicite) pour ne jamais sérialiser de hash, token ou champ privé.",
        aiPrompt: `Vérifie mes loaders / getServerSideProps alimentant ${a.name} et ajoute un select explicite pour ne jamais sérialiser de champs sensibles vers le client.`
      });
    }
  }
  return n;
}
function b(e, n) {
  const s = n.toLowerCase(), i = e.filter((r) => r.name.toLowerCase() === s);
  return i.length === 0 ? null : i.map((r) => r.value).join(", ");
}
function re(e) {
  return e === "localhost" || e === "127.0.0.1" || e === "[::1]" || e.endsWith(".local");
}
const ae = [
  "cdn.jsdelivr.net",
  "unpkg.com",
  "cdnjs.cloudflare.com",
  "ajax.googleapis.com",
  "*.googleapis.com",
  "raw.githubusercontent.com"
];
function oe(e) {
  const n = [], s = [], i = [], r = e.split(";").map((t) => t.trim()).filter(Boolean), c = /* @__PURE__ */ new Map();
  for (const t of r) {
    const o = t.split(/\s+/), u = o[0].toLowerCase(), p = o.slice(1);
    c.set(u, p);
    let a = "good";
    const d = [];
    if (p.includes("'unsafe-inline'") && (u === "script-src" || u === "default-src") && (a = "bad", d.push("Autorise 'unsafe-inline' (annule la protection XSS)"), s.push(`\`${u}\` autorise \`'unsafe-inline'\``)), p.includes("'unsafe-eval'") && (a = "bad", d.push("Autorise 'unsafe-eval' (eval / new Function)"), s.push(`\`${u}\` autorise \`'unsafe-eval'\``)), p.includes("*") && (a = "bad", d.push("Contient wildcard *"), s.push(`\`${u}\` contient un joker \`*\``)), p.some((l) => l.toLowerCase().startsWith("http:")) && (a = "bad", d.push("Autorise des origines http:// non chiffrées"), s.push(`\`${u}\` autorise \`http:\``)), u === "script-src" && !p.includes("'strict-dynamic'"))
      for (const l of ae)
        p.some((m) => m.toLowerCase().includes(l)) && (a === "good" && (a = "warn"), i.push(l), d.push(`CDN permissif (${l}) exposant à des gadgets JSONP/Angular sans 'strict-dynamic'`));
    d.length === 0 && d.push("Directive restreinte"), n.push({
      directive: u,
      values: p,
      status: a,
      note: d.join(" ; ")
    });
  }
  return c.has("frame-ancestors") || (s.push("Directive `frame-ancestors` absente"), n.push({
    directive: "frame-ancestors",
    values: ["(absente)"],
    status: "warn",
    note: "Recommandé pour bloquer le Clickjacking"
  })), c.has("object-src") || (s.push("Directive `object-src 'none'` absente"), n.push({
    directive: "object-src",
    values: ["(absente)"],
    status: "warn",
    note: "Recommandé : object-src 'none'"
  })), c.has("base-uri") || (s.push("Directive `base-uri 'self'` absente"), n.push({
    directive: "base-uri",
    values: ["(absente)"],
    status: "warn",
    note: "Recommandé : base-uri 'self' ou 'none'"
  })), { breakdown: n, weaknesses: s, gadgetHosts: i };
}
function ce(e, n, s) {
  var p, a, d;
  const i = [];
  let r = [];
  const c = e.protocol === "https:", t = re(e.hostname);
  if (!(n.length > 0))
    i.push({
      id: "hdr-not-captured",
      ruleId: "HDR-000",
      title: "En-têtes HTTP non capturés pour cet onglet",
      category: "headers",
      severity: "info",
      confidence: "high",
      cwe: "CWE-693",
      owasp: "A05:2021 Security Misconfiguration",
      summary: "La page était déjà chargée avant l'activation de l'extension. Les en-têtes de réponse HTTP n'ont pas encore été interceptés.",
      impact: "Impossible de vérifier CSP, HSTS, X-Frame-Options, COOP et Cache-Control côté réponse serveur sans recharger la page.",
      attackScenario: "Pas une faille en soi : l'extension observe les en-têtes au moment où la page est chargée depuis le serveur.",
      evidence: "0 en-tête HTTP en cache pour cet onglet.",
      remediation: "Recharge la page (F5 / Cmd+R) puis clique sur « Rescanner » pour capturer tous les en-têtes HTTP.",
      aiPrompt: "Vérifie que mon serveur ou fichier de configuration (vercel.json, next.config, netlify.toml, nginx) envoie bien les en-têtes de sécurité HTTP : Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options et Referrer-Policy."
    });
  else {
    const l = (p = e.metaTags.find(
      (v) => v.name.toLowerCase() === "content-security-policy"
    )) == null ? void 0 : p.content, m = b(n, "content-security-policy") || l || null;
    if (!m)
      i.push({
        id: "hdr-missing-csp",
        ruleId: "HDR-001",
        title: "En-tête Content-Security-Policy (CSP) absent",
        category: "headers",
        severity: "high",
        confidence: "high",
        cwe: "CWE-693",
        owasp: "A05:2021 Security Misconfiguration",
        summary: "Aucune politique CSP (Content-Security-Policy) n'est définie pour restreindre les scripts, styles et requêtes autorisés.",
        impact: "En cas de faille XSS, un attaquant peut exécuter n'importe quel script externe et exfiltrer les données utilisateurs ou tokens.",
        attackScenario: `1. Si un seul champ du site (commentaire, profil, paramètre d'URL) permet une injection HTML/JS (XSS), le navigateur n'a aucune règle pour l'en empêcher.
2. Le script injecté peut librement charger des scripts externes et envoyer les cookies/données de la victime vers un domaine tiers.`,
        evidence: "En-tête Content-Security-Policy introuvable.",
        remediation: "Définis une CSP stricte limitant `default-src 'self'`, les domaines autorisés pour `script-src`, `object-src 'none'`, `base-uri 'self'` et `frame-ancestors 'none'`.",
        codeExample: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
        aiPrompt: "Ajoute un en-tête HTTP Content-Security-Policy (CSP) strict adapté à mon projet. Bloque object-src 'none', base-uri 'self', frame-ancestors 'none' et n'autorise que les domaines légitimes."
      });
    else {
      const v = oe(m);
      if (r = v.breakdown, v.weaknesses.length > 0 || v.gadgetHosts.length > 0) {
        const y = m.toLowerCase().includes("'unsafe-inline'") || m.toLowerCase().includes("'unsafe-eval'") || v.gadgetHosts.length > 0, J = [
          ...v.weaknesses,
          ...v.gadgetHosts.length > 0 ? [`CDN permissifs dans script-src (${v.gadgetHosts.join(", ")}) pouvant servir de bypass CSP`] : []
        ];
        i.push({
          id: "hdr-weak-csp",
          ruleId: "HDR-002",
          title: "Politique Content-Security-Policy (CSP) contournable ou trop permissive",
          category: "headers",
          severity: y ? "medium" : "low",
          confidence: "high",
          cwe: "CWE-693",
          owasp: "A05:2021 Security Misconfiguration",
          summary: `Faiblesses identifiées dans la CSP : ${J.join(" ; ")}.`,
          impact: "Des directives comme `'unsafe-inline'`, `'unsafe-eval'`, `*` ou des CDN entiers dans `script-src` permettent souvent de contourner la CSP lors d'un XSS.",
          attackScenario: "1. Avec `'unsafe-inline'`, tout attribut événementiel ou balise script injectée directement dans le HTML s'exécute malgré la CSP.\n2. Avec un CDN entier autorisé sans nonce/`strict-dynamic`, un attaquant peut charger une ancienne librairie ou un endpoint JSONP hébergé sur ce même CDN pour exécuter son code.",
          evidence: `CSP observée : ${m.slice(0, 320)}${m.length > 320 ? "…" : ""}`,
          remediation: "Utilise `'strict-dynamic'` avec nonces/hashes, supprime `'unsafe-inline'` / `'unsafe-eval'`, restreins les chemins CDN exacts et ajoute `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.",
          codeExample: "Content-Security-Policy: default-src 'self'; script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
          aiPrompt: `Renforce ma Content-Security-Policy actuelle (${m.slice(0, 200)}) pour supprimer 'unsafe-inline'/'unsafe-eval'/wildcards CDN, ajouter object-src 'none', base-uri 'self' et frame-ancestors 'none'.`
        });
      }
    }
    const f = b(n, "strict-transport-security");
    if (c && !t)
      if (!f)
        i.push({
          id: "hdr-missing-hsts",
          ruleId: "HDR-003",
          title: "En-tête HSTS (Strict-Transport-Security) manquant",
          category: "headers",
          severity: "medium",
          confidence: "high",
          cwe: "CWE-319",
          owasp: "A02:2021 Cryptographic Failures",
          summary: "Le site sert en HTTPS mais n'impose pas HSTS au navigateur.",
          impact: "Exposition au downgrade SSL (SSL stripping) lors de la première connexion HTTP sur un réseau non fiable.",
          attackScenario: "1. Un utilisateur sur un Wi-Fi public tape `tonsite.com` sans préciser `https://`.\n2. Le navigateur tente d'abord une connexion HTTP en clair.\n3. Sans HSTS mémorisé, un attaquant sur le même réseau intercepte cette première requête avant la redirection HTTPS et sert une copie HTTP en clair.",
          evidence: "En-tête Strict-Transport-Security absent sur une origine HTTPS.",
          remediation: "Ajoute `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
          codeExample: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
          aiPrompt: "Configure mon hébergement ou serveur web pour renvoyer l’en-tête `Strict-Transport-Security: max-age=31536000; includeSubDomains` sur toutes les réponses HTTPS."
        });
      else {
        const v = f.match(/max-age=(\d+)/i), y = v ? Number(v[1]) : 0;
        y < 15552e3 && i.push({
          id: "hdr-weak-hsts",
          ruleId: "HDR-004",
          title: "Durée HSTS trop courte (max-age < 6 mois)",
          category: "headers",
          severity: "low",
          confidence: "high",
          cwe: "CWE-319",
          owasp: "A02:2021 Cryptographic Failures",
          summary: `HSTS est configuré avec max-age=${y}s (recommandé : >= 31536000s / 1 an).`,
          impact: "La protection contre le downgrade HTTP expire trop rapidement.",
          attackScenario: "Si l'utilisateur ne revient pas sur le site avant l'expiration de `max-age`, son navigateur oublie la règle HSTS et redevient vulnérable au downgrade HTTP sur un réseau hostile.",
          evidence: `Strict-Transport-Security: ${f}`,
          remediation: "Augmente `max-age` à `31536000` et ajoute `includeSubDomains`.",
          aiPrompt: "Mets à jour mon en-tête Strict-Transport-Security pour utiliser `max-age=31536000; includeSubDomains`."
        });
      }
    const h = b(n, "x-frame-options"), A = !!(m && m.toLowerCase().includes("frame-ancestors"));
    !h && !A && i.push({
      id: "hdr-missing-clickjacking",
      ruleId: "HDR-005",
      title: "Protection anti-Clickjacking absente (X-Frame-Options / frame-ancestors)",
      category: "headers",
      severity: "medium",
      confidence: "high",
      cwe: "CWE-1021",
      owasp: "A04:2021 Insecure Design",
      summary: "Ni `X-Frame-Options` ni la directive CSP `frame-ancestors` ne sont configurés.",
      impact: "Un site tiers peut charger ton application dans une `<iframe>` invisible (Clickjacking).",
      attackScenario: "1. L'attaquant crée une page piège attrayante (ex: un jeu ou un bouton « Gagner un lot »).\n2. Il superpose ton site dans une `<iframe>` totalement transparente (`opacity: 0`) alignée sur un bouton sensible (ex: « Supprimer mon compte » ou « Confirmer le virement »).\n3. La victime croit cliquer sur le site piège, mais clique en réalité dans ta session authentifiée.",
      evidence: "X-Frame-Options absent et CSP frame-ancestors absent.",
      remediation: "Ajoute `X-Frame-Options: DENY` (ou `SAMEORIGIN`) et `frame-ancestors 'none'` dans ta CSP.",
      codeExample: "X-Frame-Options: DENY",
      aiPrompt: "Ajoute les en-têtes `X-Frame-Options: DENY` et `frame-ancestors 'none'` dans ma CSP."
    });
    const P = b(n, "x-content-type-options");
    (!P || P.toLowerCase() !== "nosniff") && i.push({
      id: "hdr-missing-nosniff",
      ruleId: "HDR-006",
      title: "En-tête X-Content-Type-Options: nosniff manquant",
      category: "headers",
      severity: "low",
      confidence: "high",
      cwe: "CWE-16",
      owasp: "A05:2021 Security Misconfiguration",
      summary: "Le navigateur peut tenter de deviner le type MIME d'un fichier.",
      impact: "Risque d’exécution de fichiers uploadés comme du HTML/JS actif.",
      attackScenario: "1. Un utilisateur téléverse un fichier déguisé en image (`.jpg` ou `.txt`) contenant du code HTML/JS.\n2. Si le serveur renvoie un type MIME imprécis et qu'il manque `nosniff`, le navigateur peut « deviner » qu'il s'agit de HTML et exécuter le script sur ton domaine.",
      evidence: P ? `Valeur actuelle : ${P}` : "En-tête X-Content-Type-Options absent.",
      remediation: "Ajoute systématiquement `X-Content-Type-Options: nosniff`.",
      codeExample: "X-Content-Type-Options: nosniff",
      aiPrompt: "Ajoute l’en-tête HTTP `X-Content-Type-Options: nosniff` sur toutes les réponses."
    });
    const C = b(n, "referrer-policy");
    (!C || ["unsafe-url", "no-referrer-when-downgrade"].includes(
      C.toLowerCase().trim()
    )) && i.push({
      id: "hdr-weak-referrer",
      ruleId: "HDR-007",
      title: C ? `Referrer-Policy trop permissive (${C})` : "En-tête Referrer-Policy manquant",
      category: "headers",
      severity: "low",
      confidence: "high",
      cwe: "CWE-200",
      owasp: "A01:2021 Broken Access Control",
      summary: "La politique de Referrer n'est pas restreinte explicitement.",
      impact: "Fuite potentielle d'URLs complètes (tokens/IDs dans les paramètres query) vers des domaines externes.",
      attackScenario: "1. Un utilisateur consulte une page privée contenant un lien de réinitialisation ou un token dans l'URL (`?token=...`).\n2. Il clique sur un lien externe ou une image tierce.\n3. Le navigateur transmet l'URL complète (avec le token) dans l'en-tête HTTP `Referer` au site externe.",
      evidence: C ? `Referrer-Policy: ${C}` : "En-tête Referrer-Policy absent.",
      remediation: "Configure `Referrer-Policy: strict-origin-when-cross-origin` ou `no-referrer`.",
      codeExample: "Referrer-Policy: strict-origin-when-cross-origin",
      aiPrompt: "Ajoute l’en-tête `Referrer-Policy: strict-origin-when-cross-origin` à mon site."
    }), b(n, "permissions-policy") || i.push({
      id: "hdr-missing-permissions",
      ruleId: "HDR-008",
      title: "En-tête Permissions-Policy absent",
      category: "headers",
      severity: "info",
      confidence: "high",
      cwe: "CWE-16",
      owasp: "A05:2021 Security Misconfiguration",
      summary: "Les API sensibles du navigateur (caméra, micro, géolocalisation) ne sont pas explicitement restreintes.",
      impact: "Surface inutilement exposée aux scripts tiers ou iframes.",
      attackScenario: "Si un script tiers (analytics, widget) ou une iframe est compromis, aucune politique navigateur ne l'empêche de tenter d'accéder à la caméra, au micro ou à la géolocalisation.",
      evidence: "En-tête Permissions-Policy absent.",
      remediation: "Ajoute `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
      codeExample: "Permissions-Policy: camera=(), microphone=(), geolocation=()",
      aiPrompt: "Ajoute un en-tête `Permissions-Policy: camera=(), microphone=(), geolocation=()` à mon application."
    }), b(n, "cross-origin-opener-policy") || i.push({
      id: "hdr-missing-coop",
      ruleId: "HDR-010",
      title: "En-tête Cross-Origin-Opener-Policy (COOP) absent",
      category: "headers",
      severity: "info",
      confidence: "high",
      cwe: "CWE-346",
      owasp: "A05:2021 Security Misconfiguration",
      summary: "La fenêtre de ton site n'est pas isolée des autres fenêtres cross-origin (Spectre / XS-Leaks).",
      impact: "Une popup ouverte depuis un site tiers peut garder une référence limitée à la fenêtre ou faciliter certaines attaques XS-Leaks.",
      attackScenario: "Un site malveillant ouvre ton application via `window.open()` et utilise la référence de fenêtre partagée (`window.opener` / mesures temporelles) pour inférer des informations d'état (utilisateur connecté ou non).",
      evidence: "En-tête Cross-Origin-Opener-Policy absent.",
      remediation: "Ajoute `Cross-Origin-Opener-Policy: same-origin` (ou `same-origin-allow-popups` si OAuth popup utilisé).",
      codeExample: "Cross-Origin-Opener-Policy: same-origin-allow-popups",
      aiPrompt: "Ajoute `Cross-Origin-Opener-Policy: same-origin-allow-popups` (ou `same-origin`) dans mes en-têtes HTTP de sécurité."
    });
    const g = b(n, "cache-control") || "";
    !!b(n, "set-cookie") && !g.toLowerCase().includes("no-store") && !g.toLowerCase().includes("private") && i.push({
      id: "hdr-cache-with-cookie",
      ruleId: "HDR-011",
      title: "Réponse HTML avec Set-Cookie mais sans Cache-Control: private / no-store",
      category: "headers",
      severity: "medium",
      confidence: "medium",
      cwe: "CWE-524",
      owasp: "A05:2021 Security Misconfiguration",
      summary: "La page émet un `Set-Cookie` tout en n’interdisant pas le caching partagé (`no-store` / `private`).",
      impact: "Risque de mise en cache de pages personnalisées ou cookies sur un CDN/proxy intermédiaire (Web Cache Deception).",
      attackScenario: `1. Une page génère un cookie ou des données privées sans interdire la mise en cache partagée.
2. Si un CDN est trompé pour mettre cette URL en cache, le visiteur suivant peut recevoir la réponse contenant les données ou l'en-tête de session de l'utilisateur précédent.`,
      evidence: `Cache-Control: ${g || "(absent)"} | Set-Cookie présent`,
      remediation: "Définis `Cache-Control: private, no-cache, no-store, must-revalidate` sur les pages authentifiées ou émettant des cookies.",
      aiPrompt: "Configure `Cache-Control: private, no-store` sur toutes les routes qui définissent des cookies ou servent des données utilisateur privées."
    });
    const x = [
      "x-powered-by",
      "x-aspnet-version",
      "x-aspnetmvc-version",
      "server"
    ];
    for (const v of x) {
      const y = b(n, v);
      y && (v === "server" && !/[\d.]/.test(y) && y.toLowerCase() !== "express" || i.push({
        id: `hdr-leak-${v}`,
        ruleId: "HDR-009",
        title: `Divulgation de version serveur via l'en-tête "${v}"`,
        category: "headers",
        severity: "low",
        confidence: "high",
        cwe: "CWE-200",
        owasp: "A05:2021 Security Misconfiguration",
        summary: `L'en-tête \`${v}\` révèle la pile technique ou sa version (${y}).`,
        impact: "Facilite le ciblage par des scanners automatisés recherchant des CVE spécifiques à cette version.",
        attackScenario: "1. Un scanner automatique lit les en-têtes HTTP de ton site.\n2. Connaissant exactement le serveur et sa version (ex: `Nginx 1.18` ou `Express`), il teste immédiatement les vulnérabilités publiques (CVE) connues pour cette version précise.",
        evidence: `${v}: ${y}`,
        remediation: 'Désactive ou masque ces en-têtes (ex: `app.disable("x-powered-by")` sur Express, `poweredByHeader: false` dans `next.config`, `server_tokens off;` dans Nginx).',
        codeExample: `// Express:
app.disable('x-powered-by');
// Next.js (next.config.js):
poweredByHeader: false`,
        aiPrompt: `Supprime l'en-tête \`${v}: ${y}\` dans la configuration de mon serveur / framework.`
      }));
    }
    const _ = b(n, "access-control-allow-origin"), k = b(n, "access-control-allow-credentials");
    _ === "*" && (k == null ? void 0 : k.toLowerCase()) === "true" && i.push({
      id: "cors-wildcard-creds-main",
      ruleId: "CORS-001",
      title: "Configuration CORS dangereuse (* avec Credentials: true)",
      category: "transport_cors",
      severity: "high",
      confidence: "high",
      cwe: "CWE-942",
      owasp: "A01:2021 Broken Access Control",
      summary: "Le serveur renvoie `Access-Control-Allow-Origin: *` combiné à `Access-Control-Allow-Credentials: true`.",
      impact: "Indique une mauvaise configuration CORS côté backend exposant potentiellement des données authentifiées.",
      attackScenario: "Les navigateurs bloquent `*` avec `credentials: true`, mais cette erreur révèle souvent un middleware CORS bricolé qui risque de refléter aveuglément `Origin` et permettre à n'importe quel site tiers de lire les réponses authentifiées de la victime.",
      evidence: `Access-Control-Allow-Origin: ${_} | Access-Control-Allow-Credentials: ${k}`,
      remediation: "Utilise une allowlist stricte de domaines autorisés au lieu de `*`.",
      aiPrompt: "Corrige ma configuration CORS backend : remplace `origin: '*'` par une allowlist explicite de mes domaines autorisés."
    });
  }
  const u = /* @__PURE__ */ new Set();
  for (const l of s) {
    if (u.has(l.url)) continue;
    u.add(l.url);
    const m = (a = l.allowOrigin) == null ? void 0 : a.trim(), f = (d = l.allowCredentials) == null ? void 0 : d.trim().toLowerCase();
    m && (m === "*" && f === "true" ? i.push({
      id: `cors-sub-wildcard-creds-${u.size}`,
      ruleId: "CORS-002",
      title: "API / Requête avec CORS `*` et `Allow-Credentials: true`",
      category: "transport_cors",
      severity: "high",
      confidence: "high",
      cwe: "CWE-942",
      owasp: "A01:2021 Broken Access Control",
      summary: `Une réponse réseau vers ${l.url} combine wildcard CORS et credentials.`,
      impact: "Risque de fuite de données utilisateur si le backend reflète dynamiquement Origin.",
      attackScenario: "Si le serveur répond avec le domaine de l'appelant + `Allow-Credentials: true`, un site externe visité par un utilisateur connecté peut faire une requête `fetch(..., { credentials: 'include' })` et lire ses données privées.",
      evidence: `URL: ${l.url}
Access-Control-Allow-Origin: ${m}
Access-Control-Allow-Credentials: ${f}`,
      location: l.url,
      remediation: "Restreins `Access-Control-Allow-Origin` aux domaines exacts de ton frontend.",
      aiPrompt: `Vérifie la configuration CORS de l'endpoint ${l.url} : n'autorise que mon domaine frontend exact au lieu de '*'.`
    }) : m === e.origin && f === "true" && i.push({
      id: `cors-sub-origin-creds-${u.size}`,
      ruleId: "CORS-003",
      title: "Endpoint API acceptant les requêtes CORS authentifiées (à vérifier)",
      category: "transport_cors",
      severity: "info",
      confidence: "medium",
      cwe: "CWE-942",
      owasp: "A05:2021 Security Misconfiguration",
      summary: `L'endpoint ${l.url} autorise \`${m}\` avec \`Allow-Credentials: true\`.`,
      impact: "Si le backend reflète aveuglément n'importe quel en-tête `Origin` entrant, tout site tiers pourrait lire des données authentifiées.",
      attackScenario: "1. Un attaquant attire un utilisateur connecté sur un site externe qu'il contrôle.\n2. Ce site envoie une requête vers ton API avec son propre `Origin`.\n3. Si ton backend recopie cet `Origin` sans liste blanche, le navigateur autorise le site tiers à lire les données privées de la victime.",
      evidence: `URL: ${l.url}
ACAO: ${m} | ACAC: ${f}`,
      location: l.url,
      remediation: "Assure-toi que le backend valide `Origin` contre une liste blanche fixe.",
      aiPrompt: `Vérifie dans mon code backend pour ${l.url} que l'en-tête Origin est comparé à une liste blanche stricte.`
    }));
  }
  return { findings: i, cspBreakdown: r };
}
function ue(e, n) {
  const s = e.split(".").map((c) => parseInt(c, 10) || 0), i = n.split(".").map((c) => parseInt(c, 10) || 0), r = Math.max(s.length, i.length, 3);
  for (let c = 0; c < r; c++) {
    const t = s[c] ?? 0, o = i[c] ?? 0;
    if (t > o) return 1;
    if (t < o) return -1;
  }
  return 0;
}
const j = [
  {
    name: "jQuery",
    urlPattern: /jquery[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /jQuery\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "3.5.0",
    cve: "CVE-2020-11022 / CVE-2020-11023",
    advisory: "Les versions < 3.5.0 sont vulnérables à des attaques XSS via `.html()` / `jQuery.htmlPrefilter`.",
    severity: "medium"
  },
  {
    name: "Lodash",
    urlPattern: /lodash(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /lodash\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "4.17.21",
    cve: "CVE-2021-23337 / CVE-2020-8203",
    advisory: "Les versions < 4.17.21 contiennent des failles de Prototype Pollution (`merge`, `zipObjectDeep`) et Command Injection dans `template`.",
    severity: "high"
  },
  {
    name: "AngularJS (1.x)",
    urlPattern: /angular(?:\.min)?[.-](1\.\d+\.\d+)/i,
    bannerPattern: /AngularJS\s+v?(1\.\d+\.\d+)/i,
    minSafeVersion: "99.0.0",
    // EOL
    cve: "EOL (End-of-Life)",
    advisory: "AngularJS 1.x n’est plus maintenu depuis décembre 2021 et souffre de multiples vulnérabilités XSS/Sandbox bypass non corrigées.",
    severity: "high"
  },
  {
    name: "Handlebars",
    urlPattern: /handlebars(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /handlebars\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "4.7.7",
    cve: "CVE-2021-23369 / CVE-2019-19919",
    advisory: "Les versions < 4.7.7 sont exposées à des failles de Prototype Pollution / exécution de code de template.",
    severity: "high"
  },
  {
    name: "DOMPurify",
    urlPattern: /dompurify[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /DOMPurify\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "3.1.2",
    cve: "CVE-2024-45801 / CVE-2024-47875",
    advisory: "Les versions < 3.1.2 (et 2.x < 2.5.4) contiennent des failles de mutation XSS (mXSS) / Prototype Pollution.",
    severity: "medium"
  },
  {
    name: "Marked",
    urlPattern: /marked[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /marked\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "4.0.10",
    cve: "CVE-2022-21680",
    advisory: "Les versions < 4.0.10 souffrent de ReDoS et d’historique XSS selon la configuration.",
    severity: "medium"
  },
  {
    name: "Axios",
    urlPattern: /axios[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /axios\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "1.6.0",
    cve: "CVE-2023-45857",
    advisory: "Les versions < 1.6.0 pouvaient exposer le cookie XSRF-TOKEN à des hôtes tiers (fuite CSRF).",
    severity: "medium"
  },
  {
    name: "Moment.js",
    urlPattern: /moment(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /moment\.js[\s\S]{0,40}?version\s*:\s*['"]?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "2.29.4",
    cve: "CVE-2022-31129",
    advisory: "Les versions < 2.29.4 ont une faille ReDoS (Denial of Service par expression régulière).",
    severity: "low"
  },
  {
    name: "Bootstrap",
    urlPattern: /bootstrap(?:\.bundle)?(?:\.min)?[.-](\d+\.\d+\.\d+)/i,
    bannerPattern: /Bootstrap\s+v?(\d+\.\d+\.\d+)/i,
    minSafeVersion: "4.3.1",
    cve: "CVE-2019-8331",
    advisory: "Les versions < 4.3.1 (et 3.x) ont des failles XSS dans les composants Tooltip / Popover `data-template`.",
    severity: "medium"
  }
];
function le(e) {
  const n = /* @__PURE__ */ new Map(), s = [];
  for (let i = 0; i < e.scripts.length; i++) {
    const r = e.scripts[i], c = r.src || `Script inline #${i + 1}`, t = r.contentSample.slice(0, 4e3);
    for (const o of j) {
      let u = null;
      if (r.src) {
        const d = r.src.match(o.urlPattern);
        d && (u = d[1]);
      }
      if (!u && t) {
        const d = t.match(o.bannerPattern);
        d && (u = d[1]);
      }
      if (!u) continue;
      const p = ue(u, o.minSafeVersion) < 0, a = `${o.name}@${u}`;
      n.has(a) || n.set(a, {
        name: o.name,
        version: u,
        source: c,
        vulnerable: p,
        advisory: p ? o.advisory : void 0,
        cve: p ? o.cve : void 0,
        recommendedVersion: p ? o.minSafeVersion : void 0
      });
    }
  }
  for (const i of n.values()) {
    if (!i.vulnerable) continue;
    const r = j.find((c) => c.name === i.name);
    s.push({
      id: `lib-vuln-${i.name.toLowerCase().replace(/[^a-z0-9]/g, "")}-${i.version}`,
      ruleId: "SUP-001",
      title: `Librairie JS vulnérable ou obsolète : ${i.name} v${i.version}`,
      category: "supply_chain",
      severity: (r == null ? void 0 : r.severity) ?? "medium",
      confidence: "high",
      cwe: "CWE-1104",
      owasp: "A06:2021 Vulnerable and Outdated Components",
      summary: `La librairie ${i.name} en version ${i.version} a été détectée dans \`${i.source}\`.`,
      impact: `${i.advisory} (${i.cve})`,
      attackScenario: `1. Un scanner repère le numéro de version ${i.version} de ${i.name} dans le fichier ou son en-tête.
2. Comme cette version a une faille publique documentée (${i.cve}), l'attaquant sait exactement quelles fonctions du site (ex: fusion d'objets, rendu HTML ou parsing) sont vulnérables sans même avoir besoin de ton code source.`,
      evidence: `Librairie : ${i.name} ${i.version} | Référence : ${i.cve} | Source : ${i.source}`,
      location: i.source,
      remediation: i.recommendedVersion === "99.0.0" ? "Migre hors d’AngularJS 1.x vers un framework maintenu." : `Mets à jour ${i.name} vers une version >= ${i.recommendedVersion}.`,
      aiPrompt: `Mets à jour la dépendance ${i.name} (actuellement ${i.version}) vers la dernière version stable >= ${i.recommendedVersion} et corrige les éventuels breaking changes.`
    });
  }
  return { libraries: Array.from(n.values()), findings: s };
}
const de = /"(password|passwordHash|hashedPassword|password_hash|salt|secretKey|privateKey|serviceRoleKey|resetToken|verificationToken|otpCode|ssn|creditCardNumber|cvv)"\s*:/gi, pe = /(?:PrismaClient[A-Za-z]*Error|Sequelize[A-Za-z]*Error|SQLITE_ERROR|MongoServerError|Traceback \(most recent call last\)|node_modules\/[^\s"']+|at\s+[A-Za-z0-9_.]+\s+\([^\s)]+:\d+:\d+\)|SyntaxError:\s+Unexpected)/i, me = /"__schema"\s*:\s*\{[^}]*"(?:queryType|types)"/;
function ge(e, n) {
  const s = [], i = /* @__PURE__ */ new Set();
  for (const r of e) {
    const c = r.responseBodySample || "";
    if (c) {
      const t = c.match(de);
      if (t && t.length > 0) {
        const u = Array.from(
          new Set(t.map((a) => a.replace(/["':\s]/g, "")))
        ), p = `API-001:${r.url}:${u.join(",")}`;
        i.has(p) || (i.add(p), s.push({
          id: `api-excessive-${i.size}`,
          ruleId: "API-001",
          title: `Exposition de champs sensibles dans la réponse API (${u.slice(0, 3).join(", ")})`,
          category: "api_runtime",
          severity: u.some(
            (a) => /password|secret|private|serviceRole|ssn|cvv/i.test(a)
          ) ? "critical" : "high",
          confidence: "high",
          cwe: "CWE-213",
          owasp: "API3:2023 Broken Object Property Level Authorization",
          summary: `La réponse JSON de \`${r.method} ${r.url}\` contient des propriétés sensibles (${u.join(", ")}).`,
          impact: "Même si ton interface graphique ne les affiche pas, tout utilisateur ou attaquant peut lire ces champs dans l’onglet Réseau.",
          attackScenario: "1. L'utilisateur ouvre simplement l'onglet Réseau (F12) pendant sa navigation normale.\n2. Il clique sur la requête API et consulte la réponse JSON brute qui contient les champs internes (`" + u.slice(0, 2).join("`, `") + "`) que l'interface cachait visuellement.",
          evidence: `${r.method} ${r.url} (${r.status})
Champs exposés : ${u.join(", ")}`,
          location: r.url,
          remediation: "Utilise un DTO ou une clause `select` explicite côté backend (Prisma/Drizzle/SQL) pour ne retourner que les champs strictement nécessaires au client.",
          aiPrompt: `Sur l'endpoint ${r.method} ${r.url}, filtre la réponse JSON côté serveur (avec un DTO ou \`select\` explicite) pour ne jamais renvoyer les champs sensibles : ${u.join(", ")}.`
        }));
      }
      const o = c.match(pe);
      if (o && (r.status >= 400 || !n)) {
        const u = `API-002:${r.url}`;
        i.has(u) || (i.add(u), s.push({
          id: `api-stacktrace-${i.size}`,
          ruleId: "API-002",
          title: `Fuite de stack trace / erreur technique serveur sur ${r.status}`,
          category: "api_runtime",
          severity: n ? "low" : "medium",
          confidence: "high",
          cwe: "CWE-209",
          owasp: "A05:2021 Security Misconfiguration",
          summary: `L'endpoint \`${r.method} ${r.url}\` expose des détails internes (stack trace, ORM ou chemins serveur).`,
          impact: "Révèle la structure des dossiers, la base de données/ORM utilisée et facilite la recherche de vecteurs d’attaque ciblés.",
          attackScenario: `1. En provoquant volontairement une erreur de saisie ou un type inattendu dans un formulaire/API, le serveur renvoie la trace d'erreur complète.
2. L'attaquant découvre les chemins exacts des fichiers, le moteur SQL/ORM utilisé et la logique interne qui a échoué.`,
          evidence: `${r.method} ${r.url} -> HTTP ${r.status}
Extrait : ${o[0].slice(0, 140)}`,
          location: r.url,
          remediation: 'En production, attrape les erreurs côté serveur, logue-les en interne et renvoie uniquement un message générique au client (ex: `{ error: "Internal Server Error" }`).',
          aiPrompt: `Ajoute un gestionnaire d'erreurs global sur ${r.url} pour masquer les stack traces et détails ORM/DB en production et ne renvoyer qu'un message d'erreur générique.`
        }));
      }
      if (!n && me.test(c)) {
        const u = `API-004:${r.url}`;
        i.has(u) || (i.add(u), s.push({
          id: `api-graphql-introspection-${i.size}`,
          ruleId: "API-004",
          title: "Introspection GraphQL (__schema) active en production",
          category: "api_runtime",
          severity: "medium",
          confidence: "high",
          cwe: "CWE-200",
          owasp: "A05:2021 Security Misconfiguration",
          summary: `Le serveur GraphQL (${r.url}) a renvoyé son schéma complet via \`__schema\`.`,
          impact: "Permet de cartographier instantanément toutes les queries, mutations et types internes de ton API.",
          attackScenario: `1. L'attaquant envoie une requête standard d'introspection GraphQL vers l'endpoint.
2. Le serveur répond avec la documentation complète de chaque table, champ et mutation (y compris d'éventuelles mutations admin oubliées).`,
          evidence: `${r.method} ${r.url} contient "__schema"`,
          location: r.url,
          remediation: 'Désactive l’introspection GraphQL en production (`introspection: process.env.NODE_ENV !== "production"`).',
          aiPrompt: `Désactive l'introspection GraphQL en production sur ${r.url}.`
        }));
      }
    }
    if (r.hasAuthRequestHeader && r.status === 200) {
      const t = (r.responseCacheControl || "").toLowerCase();
      if (!t.includes("no-store") && !t.includes("private")) {
        const o = `API-003:${r.url}`;
        i.has(o) || (i.add(o), s.push({
          id: `api-auth-cache-${i.size}`,
          ruleId: "API-003",
          title: "Réponse API authentifiée sans Cache-Control: no-store / private",
          category: "api_runtime",
          severity: "low",
          confidence: "medium",
          cwe: "CWE-524",
          owasp: "A05:2021 Security Misconfiguration",
          summary: `La requête authentifiée vers \`${r.url}\` n'interdit pas la mise en cache partagée.`,
          impact: "Des proxies ou navigateurs partagés pourraient conserver des données privées en cache.",
          attackScenario: "Sur un poste partagé ou derrière un proxy mal configuré, la réponse JSON contenant des informations personnelles reste stockée dans le cache et peut être relue après la session.",
          evidence: `${r.method} ${r.url} | Cache-Control: ${r.responseCacheControl || "(absent)"}`,
          location: r.url,
          remediation: "Ajoute `Cache-Control: no-store, private` sur les endpoints API retournant des données authentifiées.",
          aiPrompt: `Ajoute l'en-tête \`Cache-Control: no-store, private\` sur l'endpoint authentifié ${r.url}.`
        }));
      }
    }
  }
  return s;
}
function O(e) {
  const n = e.trim();
  return n.length <= 12 ? `${n.slice(0, 3)}***${n.slice(-2)}` : `${n.slice(0, 8)}…${n.slice(-4)} (${n.length} chars)`;
}
function fe(e) {
  try {
    const n = e.split(".");
    if (n.length !== 3) return null;
    const s = (i) => {
      const r = i.replace(/-/g, "+").replace(/_/g, "/"), c = r + "=".repeat((4 - r.length % 4) % 4);
      return JSON.parse(atob(c));
    };
    return { header: s(n[0]), payload: s(n[1]) };
  } catch {
    return null;
  }
}
const he = [
  {
    ruleId: "SEC-001",
    title: "Clé API secrète OpenAI exposée côté client",
    severity: "critical",
    confidence: "high",
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Une clé secrète OpenAI (`sk-...` / `sk-proj-...`) a été détectée dans le code ou le stockage navigateur.",
    impact: "N'importe quel visiteur peut copier cette clé et consommer ton quota/crédit OpenAI à tes frais ou accéder à tes assistants/fichiers.",
    attackScenario: "1. Un visiteur ou un robot ouvre l'inspecteur réseau / les fichiers JS publics de ton site.\n2. Il repère la chaîne `sk-...` envoyée au navigateur.\n3. Il réutilise cette clé depuis son propre script pour appeler l'API OpenAI (génération de texte/images ou lecture des fichiers/assistants liés au projet), sur ta facturation.",
    remediation: "Révoque immédiatement cette clé sur platform.openai.com, crée une nouvelle clé et place tous les appels OpenAI dans une route API serveur.",
    aiPrompt: "Déplace mes appels à l'API OpenAI hors du code frontend vers une route API backend / Edge Function sécurisée utilisant `process.env.OPENAI_API_KEY` (sans préfixe NEXT_PUBLIC_ ou VITE_)."
  },
  {
    ruleId: "SEC-002",
    title: "Clé API secrète Anthropic (Claude) exposée côté client",
    severity: "critical",
    confidence: "high",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Une clé API Anthropic (`sk-ant-...`) est présente dans le bundle client.",
    impact: "Exposition directe de ton compte Anthropic à des abus financiers et fuites de données.",
    attackScenario: "1. Le bundle JS téléchargé par tout navigateur contient la clé `sk-ant-...`.\n2. Un tiers extrait la clé dans l'onglet Sources des DevTools.\n3. Il l'utilise en dehors de ton site pour consommer tes crédits API Anthropic sans aucune limite applicative.",
    remediation: "Révoque la clé dans la console Anthropic et déplace les appels API vers le serveur.",
    aiPrompt: "Supprime la clé Anthropic du frontend et crée un endpoint backend proxy pour appeler Anthropic avec une variable d’environnement serveur."
  },
  {
    ruleId: "SEC-003",
    title: "Clé secrète Stripe Production exposée (sk_live / rk_live)",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g,
    cwe: "CWE-798",
    owasp: "A02:2021 Cryptographic Failures",
    summary: "Une clé secrète Stripe de production (`sk_live_` ou `rk_live_`) est exposée côté navigateur.",
    impact: "Un attaquant peut rembourser des paiements, lire les données clients, créer des transferts ou modifier tes produits Stripe.",
    attackScenario: "1. La clé `sk_live_` est lisible en clair dans le code frontend.\n2. Contrairement à `pk_live_`, une clé secrète donne accès en lecture/écriture à ton compte Stripe.\n3. Un attaquant peut lister tes clients, consulter les factures/emails, déclencher des remboursements ou créer des coupons de réduction à 100 %.",
    remediation: "Fais immédiatement une rotation de clé dans le Dashboard Stripe. Seule la clé publique (`pk_live_...`) doit exister côté frontend.",
    aiPrompt: "Retire immédiatement la clé Stripe secrète (sk_live_/rk_live_) du frontend et utilise uniquement `pk_live_` côté client avec des API routes serveur pour Stripe."
  },
  {
    ruleId: "SEC-004",
    title: "Clé Stripe Test exposée côté client (sk_test)",
    severity: "high",
    confidence: "high",
    regex: /\bsk_test_[A-Za-z0-9]{16,}\b/g,
    cwe: "CWE-798",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Une clé secrète Stripe de test (`sk_test_`) est présente côté frontend.",
    impact: "Révèle une architecture non sécurisée qui risque d’exposer la vraie `sk_live_` lors du passage en production.",
    attackScenario: "1. Quelqu'un extrait `sk_test_` du JS et manipule directement tes objets de test Stripe (clients, webhooks, paiements fictifs).\n2. Surtout, lors de la mise en production, le simple remplacement par `sk_live_` dans la même variable d'environnement exposera instantanément le vrai compte.",
    remediation: "Déplace toute utilisation de `sk_test_` / `STRIPE_SECRET_KEY` vers le backend uniquement.",
    aiPrompt: "Déplace les appels Stripe utilisant `sk_test_` vers une route backend sécurisée."
  },
  {
    ruleId: "SEC-005",
    title: "Clé d’accès AWS (Access Key ID) exposée",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Un identifiant de clé IAM AWS (`AKIA...`) a été trouvé côté client.",
    impact: "Associé à la Secret Access Key, il permet de compromettre ton compte AWS (S3, EC2, RDS, facturation).",
    attackScenario: "1. Des bots surveillent en permanence les sites publics à la recherche de motifs `AKIA...`.\n2. Si la Secret Key associée est dans le même fichier, ils prennent le contrôle des permissions IAM de cette clé (téléchargement de buckets S3 privés, création de serveurs de minage à tes frais).",
    remediation: "Désactive et supprime cette clé dans AWS IAM immédiatement, puis utilise des rôles IAM ou URLs pré-signées générées côté serveur.",
    aiPrompt: "Supprime les clés AWS du frontend et génère des URLs pré-signées ou appels S3 uniquement depuis un backend authentifié."
  },
  {
    ruleId: "SEC-006",
    title: "Token GitHub personnel ou OAuth exposé",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,})\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Un token GitHub (`ghp_` / `github_pat_`) est exposé publiquement.",
    impact: "Accès possible à tes dépôts privés, secrets CI/CD, code source et actions GitHub.",
    attackScenario: `1. Un attaquant récupère le token dans le code client.
2. Il interroge l'API GitHub pour lister les dépôts accessibles et cloner ton code privé.
3. S'il a les droits d'écriture, il peut pousser du code malveillant dans tes dépôts ou workflows.`,
    remediation: "Révoque le token dans GitHub Settings -> Developer settings -> Personal access tokens.",
    aiPrompt: "Retire le token GitHub du code client et gère les appels API GitHub côté serveur."
  },
  {
    ruleId: "SEC-007",
    title: "Chaîne de connexion Base de Données avec mot de passe exposée",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"'`<>]+:[^@\s"'`<>]+@[^\s"'`<>]+/gi,
    cwe: "CWE-798",
    owasp: "A02:2021 Cryptographic Failures",
    summary: "Une URI de base de données contenant utilisateur et mot de passe a été trouvée dans le code client.",
    impact: "Compromission totale de la base de données (lecture, suppression, vol de toutes les données utilisateurs).",
    attackScenario: `1. L'URI complète (hôte, port, utilisateur, mot de passe, nom de base) est lisible dans le navigateur.
2. Si la base accepte les connexions publiques (fréquent sur les services cloud managés), un attaquant s'y connecte directement avec un client SQL/Mongo et exporte ou efface toutes les tables.`,
    remediation: "Change immédiatement le mot de passe de la base de données et assure-toi que `DATABASE_URL` reste strictement côté serveur.",
    aiPrompt: "Retire la chaîne de connexion base de données du frontend, régénère les identifiants DB et vérifie que les requêtes DB passent uniquement par des API serveur."
  },
  {
    ruleId: "SEC-008",
    title: "Clé privée cryptographique exposée dans le frontend",
    severity: "critical",
    confidence: "high",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    cwe: "CWE-321",
    owasp: "A02:2021 Cryptographic Failures",
    summary: "Un bloc `-----BEGIN ... PRIVATE KEY-----` est présent côté client.",
    impact: "Permet d’usurper l’identité du serveur, signer des JWT/tokens frauduleux ou déchiffrer des communications.",
    attackScenario: `1. Un attaquant copie la clé privée depuis le bundle.
2. Si cette clé signe tes jetons d'authentification (RS256) ou certifie un service, il peut générer lui-même des jetons valides pour n'importe quel compte administrateur.`,
    remediation: "Révoque et régénère la paire de clés, et garde toute clé privée sur le serveur uniquement.",
    aiPrompt: "Supprime la clé privée du code client, régénère une nouvelle clé et déplace la signature/chiffrement côté backend."
  },
  {
    ruleId: "SEC-009",
    title: "Clé API Google / Firebase / Gemini exposée côté client (AIza...)",
    severity: "medium",
    confidence: "high",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    cwe: "CWE-200",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Une clé Google API (`AIza...`) est présente dans le bundle client.",
    impact: "Si elle donne accès à Gemini API ou des API Google Maps payantes sans restriction HTTP Referrer, elle peut être abusée à tes frais.",
    attackScenario: "1. Un tiers récupère la clé `AIza...` dans le code source de la page.\n2. Si tu n'as pas verrouillé la clé sur ton domaine exact dans Google Cloud Console, il l'intègre sur son propre site ou appelle Gemini API directement sur ton quota payant.",
    remediation: "Restreins cette clé par HTTP Referrer et API autorisées dans Google Cloud Console. Pour Gemini API, passe impérativement par un backend.",
    aiPrompt: "Vérifie l'usage de ma clé Google `AIza...` : si elle sert à Gemini API ou des API sensibles, déplace-la vers une route serveur ; sinon, ajoute des restrictions HTTP Referrer."
  },
  {
    ruleId: "SEC-010",
    title: "Webhook Discord ou Slack exposé côté client",
    severity: "high",
    confidence: "high",
    regex: /https:\/\/(?:discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+|hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+)/g,
    cwe: "CWE-798",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Une URL de webhook Discord ou Slack est exposée dans le navigateur.",
    impact: "N’importe qui peut spammer tes canaux internes, envoyer du phishing à ton équipe ou supprimer le webhook.",
    attackScenario: `1. Un visiteur lit l'URL du webhook dans le code JS.
2. Il envoie des requêtes HTTP POST vers cette URL pour inonder ton canal Slack/Discord de faux messages ou de liens piégés destinés à ton équipe.`,
    remediation: "Régénère le webhook et envoie les notifications depuis une route backend uniquement.",
    aiPrompt: "Déplace l’envoi vers le webhook Discord/Slack dans une route API serveur et régénère l’URL du webhook."
  },
  {
    ruleId: "SEC-011",
    title: "Clé API SendGrid / Resend / Mailgun exposée",
    severity: "high",
    confidence: "high",
    regex: /\b(?:SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|re_[A-Za-z0-9]{20,}|key-[0-9a-zA-Z]{32})\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Une clé d’API d’envoi d’emails (SendGrid / Resend / Mailgun) a été détectée côté client.",
    impact: "Un tiers peut envoyer des emails de spam ou de phishing avec ton domaine et ruiner sa réputation.",
    attackScenario: `1. La clé du service d'emailing est extraite du navigateur.
2. Un spammeur l'utilise pour envoyer des milliers d'emails frauduleux signés par ton propre domaine vérifié (SPF/DKIM), ce qui fait blacklister ton domaine.`,
    remediation: "Révoque cette clé API et effectue les envois d’emails uniquement côté serveur.",
    aiPrompt: "Déplace l’envoi d’emails vers une route API backend et supprime la clé API du code frontend."
  },
  {
    ruleId: "SEC-012",
    title: "Variable publique portant un nom de secret (NEXT_PUBLIC_ / VITE_)",
    severity: "high",
    confidence: "medium",
    regex: /\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|ADMIN_KEY|API_SECRET)\b/g,
    cwe: "CWE-200",
    owasp: "A05:2021 Security Misconfiguration",
    summary: "Une variable préfixée pour le navigateur (`NEXT_PUBLIC_` / `VITE_`) semble contenir un secret.",
    impact: "Toutes ces variables sont injectées en clair dans le bundle JS public.",
    attackScenario: "1. Au moment du build (Vite/Next.js), toute variable préfixée `VITE_` ou `NEXT_PUBLIC_` est remplacée littéralement par sa valeur dans le JavaScript public.\n2. Tout visiteur peut la lire simplement en inspectant les fichiers statiques du site.",
    remediation: "Supprime le préfixe `NEXT_PUBLIC_` / `VITE_` et utilise ces secrets uniquement côté serveur.",
    aiPrompt: "Audite toutes mes variables `NEXT_PUBLIC_*` / `VITE_*` contenant SECRET, PRIVATE, SERVICE_ROLE ou PASSWORD et déplace leur usage côté serveur."
  },
  {
    ruleId: "SEC-015",
    title: "Clé API IA HuggingFace / Groq / Replicate exposée côté client",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:hf_[A-Za-z0-9]{28,}|gsk_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{28,})\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Un token IA (HuggingFace `hf_`, Groq `gsk_` ou Replicate `r8_`) est exposé côté navigateur.",
    impact: "Permet à tout visiteur d’exécuter des inférences payantes sur ton compte ou d’accéder à tes modèles privés.",
    attackScenario: `1. Un attaquant récupère le token dans le code client.
2. Il l'utilise dans ses propres scripts pour exécuter des modèles payants ou télécharger tes datasets/modèles privés sur ton quota.`,
    remediation: "Révoque le token et proxifie les appels IA via une route API serveur.",
    aiPrompt: "Supprime les tokens HuggingFace/Groq/Replicate du frontend et déplace les appels vers une route API backend."
  },
  {
    ruleId: "SEC-016",
    title: "Clé secrète Clerk / Mapbox / Linear / Notion / Slack exposée",
    severity: "critical",
    confidence: "high",
    regex: /\b(?:sk_live_[A-Za-z0-9]{24,}|sk\.eyJ[A-Za-z0-9._-]{30,}|lin_api_[A-Za-z0-9]{30,}|ntn_[A-Za-z0-9]{30,}|xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,})\b/g,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    summary: "Une clé secrète SaaS (Mapbox `sk.`, Linear, Notion ou Slack) a été trouvée dans le frontend.",
    impact: "Accès non autorisé à tes données SaaS internes, workspaces ou quotas.",
    attackScenario: `1. Le token SaaS est lu dans le code JS du navigateur.
2. L'attaquant appelle directement l'API du fournisseur (Notion, Linear, Slack, Clerk) avec ce token pour lire tes pages internes, tickets ou comptes utilisateurs.`,
    remediation: "Révoque immédiatement la clé dans le tableau de bord du fournisseur et passe par un backend.",
    aiPrompt: "Retire cette clé secrète SaaS du code client, régénère-la chez le fournisseur et déplace son utilisation côté serveur."
  }
], F = /\b(?:api[_-]?secret|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|private[_-]?key|master[_-]?key|auth[_-]?secret|admin[_-]?password|db[_-]?password|supabase[_-]?service[_-]?role)\b\s*[:=]\s*["'`]([^"'`\s]{16,120})["'`]/gi;
function ve(e) {
  const n = [], s = /* @__PURE__ */ new Set(), i = [
    { label: "HTML Document", content: e.htmlSample }
  ];
  e.scripts.forEach((t, o) => {
    var p;
    const u = t.src || `Script inline #${o + 1}`;
    t.contentSample && i.push({
      label: u,
      content: t.contentSample
    }), (p = t.sourceMapVerified) != null && p.contentSample && i.push({
      label: `${u} (SourceMap .map)`,
      content: t.sourceMapVerified.contentSample
    });
  }), e.globalHints.nextDataSample && i.push({
    label: "#__NEXT_DATA__",
    content: e.globalHints.nextDataSample
  }), e.globalHints.nuxtDataSample && i.push({
    label: "#__NUXT_DATA__",
    content: e.globalHints.nuxtDataSample
  });
  for (const t of e.globalHints.exposedEnvObjects)
    i.push({
      label: `#${t.name}`,
      content: t.preview
    });
  for (const t of e.storageEntries)
    i.push({
      label: `${t.storageType}["${t.key}"]`,
      content: t.rawValue
    });
  for (const t of he)
    for (const o of i) {
      t.regex.lastIndex = 0;
      let u;
      for (; (u = t.regex.exec(o.content)) !== null; ) {
        const p = u[0], a = O(p), d = `${t.ruleId}:${a}`;
        if (s.has(d)) continue;
        s.add(d);
        const l = E(
          o.content,
          u.index,
          p.length,
          a
        );
        if (n.push({
          id: `secret-${t.ruleId.toLowerCase()}-${s.size}`,
          ruleId: t.ruleId,
          title: t.title,
          category: "secrets",
          severity: t.severity,
          confidence: t.confidence,
          cwe: t.cwe,
          owasp: t.owasp,
          summary: t.summary,
          impact: t.impact,
          attackScenario: t.attackScenario,
          evidence: `Extrait masqué : ${a} (${o.label})`,
          location: o.label,
          line: l.line,
          column: l.column,
          codeSnippet: l.snippet,
          remediation: t.remediation,
          aiPrompt: t.aiPrompt
        }), s.size > 50) break;
      }
    }
  for (const t of i) {
    F.lastIndex = 0;
    let o;
    for (; (o = F.exec(t.content)) !== null; ) {
      const u = o[1];
      if (!u || Q(u)) continue;
      const p = Z(u);
      if (p < 3.5) continue;
      const a = O(u), d = `SEC-017:${a}`;
      if (s.has(d)) continue;
      s.add(d);
      const l = E(
        t.content,
        o.index,
        o[0].length,
        o[0].replace(u, a)
      );
      n.push({
        id: `secret-entropy-${s.size}`,
        ruleId: "SEC-017",
        title: `Assignation de secret haute entropie détectée (entropie ${p.toFixed(2)})`,
        category: "secrets",
        severity: "high",
        confidence: "medium",
        cwe: "CWE-798",
        owasp: "A07:2021 Identification and Authentication Failures",
        summary: "Une variable nommée comme un secret contient une chaîne aléatoire à haute entropie dans le code client.",
        impact: "Exposition potentielle d’un secret applicatif (JWT secret, clé HMAC, mot de passe admin ou clé API privée).",
        attackScenario: "1. En recherchant des mots-clés comme `secret` ou `private_key` dans le JS public, un analyste repère cette valeur aléatoire.\n2. Si c'est un secret de signature JWT ou une clé API backend, il peut forger des sessions ou accéder à tes endpoints privés.",
        evidence: `Valeur masquée : ${a} | Entropie : ${p.toFixed(2)} bits/char`,
        location: t.label,
        line: l.line,
        column: l.column,
        codeSnippet: l.snippet,
        remediation: "Vérifie cette constante et déplace-la dans une variable d’environnement serveur si elle protège une ressource backend.",
        aiPrompt: `Audite la variable contenant le secret masqué ${a} dans ${t.label} et déplace-la côté serveur si c'est un secret privé.`
      });
    }
  }
  const r = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
  let c = !1;
  for (const t of i) {
    r.lastIndex = 0;
    let o;
    for (; (o = r.exec(t.content)) !== null; ) {
      const u = o[0], p = fe(u);
      if (!p) continue;
      const a = String(p.header.alg ?? "").toLowerCase(), d = String(p.payload.iss ?? "").toLowerCase(), l = String(p.payload.role ?? "").toLowerCase(), m = O(u), f = E(t.content, o.index, u.length, m);
      if (a === "none") {
        const h = `JWT-NONE:${m}`;
        s.has(h) || (s.add(h), n.push({
          id: `secret-jwt-none-${s.size}`,
          ruleId: "SEC-018",
          title: 'JWT avec algorithme "none" non signé détecté',
          category: "secrets",
          severity: "critical",
          confidence: "high",
          cwe: "CWE-347",
          owasp: "A07:2021 Identification and Authentication Failures",
          summary: 'Un token JWT utilise `"alg": "none"`, c’est-à-dire aucune signature cryptographique.',
          impact: "N’importe qui peut forger ou modifier le contenu du JWT sans connaître de clé secrète.",
          attackScenario: `1. Un attaquant décode le JWT (simple Base64).
2. Il modifie l'identifiant utilisateur ou ajoute \`"role": "admin"\` dans le payload tout en gardant \`"alg": "none"\`.
3. Si le serveur accepte ce format sans vérifier l'algorithme, il se connecte en tant qu'administrateur sans mot de passe.`,
          evidence: `Header JWT: ${JSON.stringify(p.header)} | ${m}`,
          location: t.label,
          line: f.line,
          column: f.column,
          codeSnippet: f.snippet,
          remediation: 'Rejette strictement `alg: "none"` côté serveur et impose HS256/RS256/EdDSA avec vérification de signature.',
          aiPrompt: 'Vérifie la validation JWT côté serveur pour rejeter `alg: "none"` et forcer une liste blanche explicite d’algorithmes (ex: HS256 ou RS256).'
        }));
      }
      if (d === "supabase" && l === "service_role") {
        const h = `SUPA-SVC:${m}`;
        s.has(h) || (s.add(h), n.push({
          id: `secret-supabase-service-role-${s.size}`,
          ruleId: "SEC-013",
          title: 'CRITIQUE : Clé Supabase "service_role" exposée dans le frontend !',
          category: "secrets",
          severity: "critical",
          confidence: "high",
          cwe: "CWE-798",
          owasp: "A01:2021 Broken Access Control",
          summary: 'Un JWT Supabase contenant `"role": "service_role"` a été détecté dans le code client.',
          impact: "La clé `service_role` contourne intégralement toutes les règles Row Level Security (RLS). Tout visiteur peut lire, modifier ou supprimer toute la base Supabase !",
          attackScenario: "1. L'attaquant inspecte tes requêtes réseau ou ton bundle JS et récupère l'URL Supabase + le JWT `service_role`.\n2. Il appelle l'API REST Supabase publique (`rest/v1/users`) depuis son navigateur avec ce JWT en header `apikey`/`Authorization`.\n3. Supabase désactive alors automatiquement toutes les protections RLS et lui donne un accès administrateur complet à toutes les tables et au Storage.",
          evidence: `JWT décodé : { iss: "supabase", role: "service_role" } | Extrait : ${m} (${t.label})`,
          location: t.label,
          line: f.line,
          column: f.column,
          codeSnippet: f.snippet,
          remediation: "Révoque/régénère immédiatement la clé `service_role` dans Supabase Settings -> API. Utilise exclusivement `anon` côté navigateur avec RLS activé sur chaque table.",
          aiPrompt: "URGENT : Remplace immédiatement la clé Supabase `service_role` dans mon code frontend par `NEXT_PUBLIC_SUPABASE_ANON_KEY` / `VITE_SUPABASE_ANON_KEY`, déplace les opérations admin vers une Edge Function / API route serveur, et vérifie que RLS est activé sur toutes les tables."
        }));
      } else d === "supabase" && l === "anon" && !c && (c = !0, n.push({
        id: "secret-supabase-anon-info",
        ruleId: "SEC-014",
        title: 'Clé Supabase "anon" détectée — Vérifier Row Level Security (RLS)',
        category: "secrets",
        severity: "info",
        confidence: "high",
        cwe: "CWE-284",
        owasp: "A01:2021 Broken Access Control",
        summary: 'Une clé publique Supabase (`role: "anon"`) est utilisée côté client (normal pour Supabase), mais cela rend la sécurité dépendante de tes politiques RLS.',
        impact: "Si une seule table Supabase n’a pas RLS activé, n’importe qui peut la lire ou l’écrire directement avec cette clé `anon`.",
        attackScenario: "1. La clé `anon` étant publique par conception, un attaquant peut interroger directement l'API Supabase en dehors de ton interface.\n2. S'il trouve une table où RLS a été oublié (fréquent lors d'une création rapide), il lit ou modifie toutes les lignes de cette table sans passer par ton UI.",
        evidence: `JWT Supabase role="anon" détecté dans ${t.label}`,
        location: t.label,
        line: f.line,
        column: f.column,
        remediation: "Vérifie dans le Supabase SQL Editor que `ENABLE ROW LEVEL SECURITY` et des `CREATE POLICY` strictes sont en place sur 100% des tables.",
        aiPrompt: "Génère une migration SQL Supabase qui vérifie que RLS (Row Level Security) est activé sur toutes mes tables et ajoute des politiques strictes basées sur `auth.uid() = user_id`."
      }));
    }
  }
  return n;
}
const Se = {
  "SEC-013": [
    "Ouvrir F12 -> Sources et rechercher la signature `service_role` dans les bundles listés.",
    "Ouvrir Supabase Dashboard -> Table Editor et vérifier que RLS est activé sur 100 % des tables.",
    "Après déplacement côté serveur, révoquer la clé dans Supabase Settings -> API."
  ],
  "SEC-014": [
    "Ouvrir Supabase Dashboard -> Authentication -> Policies.",
    "Confirmer que chaque table publique possède une politique `SELECT/INSERT/UPDATE/DELETE` restrictive liée à `auth.uid()`."
  ],
  "HDR-001": [
    "Ouvrir F12 -> Réseau -> sélectionner le document HTML principal -> En-têtes de réponse.",
    "Vérifier l'absence de `Content-Security-Policy` et tester votre future CSP avec `Content-Security-Policy-Report-Only` d'abord."
  ],
  "HDR-002": [
    "Ouvrir F12 -> Réseau -> inspecter la valeur exacte de `Content-Security-Policy`.",
    "Valider la politique dans l'outil officiel CSP Evaluator de Google pour éliminer les directives contournables."
  ],
  "HDR-005": [
    "Ouvrir F12 -> Réseau -> vérifier l’absence de `X-Frame-Options` et de `frame-ancestors` dans la CSP.",
    "Après ajout, vérifier que la page refuse d’être intégrée dans une page test locale avec `<iframe>`."
  ],
  "COOKIE-001": [
    "Ouvrir F12 -> Application -> Cookies -> vérifier que la colonne `HttpOnly` est décochée.",
    "Dans F12 -> Console, taper `document.cookie` : si le nom du cookie apparaît, il est lisible par JavaScript."
  ],
  "STOR-001": [
    "Ouvrir F12 -> Application -> Local Storage / Session Storage.",
    "Confirmer la présence du jeton JWT en clair et vérifier son remplacement par un cookie `HttpOnly` après correction."
  ],
  "CFG-001": [
    "Ouvrir F12 -> Sources -> vérifier si les fichiers `.ts` / `.tsx` originaux apparaissent dans l’arborescence.",
    "Recompiler avec `sourcemap: false` et vérifier que l’arborescence source originale a disparu."
  ],
  "API-001": [
    "Ouvrir F12 -> Réseau -> cliquer sur la requête API et inspecter l’onglet Réponse.",
    "Confirmer les champs superflus renvoyés et vérifier leur suppression après ajout du `select` / DTO serveur."
  ],
  "SUP-001": [
    "Exécuter `npm audit` (ou `pnpm audit`) dans le terminal du projet pour lister les avis de sécurité exacts.",
    "Mettre à jour le paquet concerné dans `package.json` et relancer un build."
  ],
  "BAAS-001": [
    "Ouvrir Firebase Console -> Firestore Database -> Onglet Rules (et Storage -> Rules).",
    "Vérifier qu’aucune règle ne contient `allow read, write: if true;`."
  ]
}, be = {
  secrets: [
    "Rechercher la clé/chaîne dans votre éditeur de code (VS Code / Cursor) pour localiser le fichier source.",
    "Déplacer le secret dans `.env` côté serveur (sans préfixe `NEXT_PUBLIC_` ou `VITE_`) et révoquer la clé exposée."
  ],
  headers: [
    "Ouvrir F12 -> Réseau -> document principal -> En-têtes de réponse pour confirmer la valeur actuelle.",
    "Mettre à jour la configuration serveur/hébergeur (`vercel.json`, `next.config`, `netlify.toml`, Nginx) puis recharger."
  ],
  cookies_storage: [
    "Ouvrir F12 -> Application -> Cookies / Storage pour observer l’état réel dans le navigateur.",
    "Appliquer les flags `HttpOnly`, `Secure`, `SameSite=Lax` côté serveur et vérifier après reconnexion."
  ],
  dom_xss: [
    "Utiliser le bouton « Voir sur la page » (si disponible) ou rechercher le motif dans votre code source.",
    "Vérifier que toute donnée externe est échappée ou assainie (`DOMPurify.sanitize`) avant rendu."
  ],
  transport_cors: [
    "Ouvrir F12 -> Réseau et filtrer par `http://` ou inspecter les en-têtes `Access-Control-Allow-*`.",
    "Forcer HTTPS / `wss://` et restreindre CORS à une liste blanche explicite d’origines."
  ],
  config_leaks: [
    "Inspecter le code source généré (F12 -> Sources ou `#__NEXT_DATA__`) pour confirmer les données exposées.",
    "Filtrer côté serveur et désactiver les options de debug/source maps en production."
  ],
  supply_chain: [
    "Vérifier vos dépendances externes dans `package.json` et balises `<script>`/`<link>` CDN.",
    "Mettre à jour vers la version corrigée et activer les attributs `integrity` (SRI) pour les CDN statiques."
  ],
  api_runtime: [
    "Ouvrir F12 -> Réseau -> XHR/Fetch pour inspecter le corps JSON et les en-têtes renvoyés par l’endpoint.",
    "Appliquer un filtrage strict des champs retournés et masquer les erreurs internes en production."
  ]
};
function ye(e) {
  return Se[e.ruleId] ?? be[e.category];
}
const N = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4
}, Ae = {
  critical: 25,
  high: 14,
  medium: 7,
  low: 3,
  info: 0
};
function M(e) {
  return `${e.ruleId}::${e.location ?? ""}::${e.title}`;
}
function Ce(e) {
  const n = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  }, s = {
    secrets: 0,
    headers: 0,
    cookies_storage: 0,
    dom_xss: 0,
    transport_cors: 0,
    config_leaks: 0,
    supply_chain: 0,
    api_runtime: 0
  };
  let i = 0;
  for (const t of e)
    n[t.severity]++, s[t.category]++, i += Ae[t.severity];
  let r = Math.max(0, 100 - i);
  n.critical > 0 && r > 45 ? r = 45 : n.high > 0 && r > 75 && (r = 75);
  let c = "F";
  return r >= 95 && n.critical === 0 && n.high === 0 ? c = "A+" : r >= 85 ? c = "A" : r >= 70 ? c = "B" : r >= 55 ? c = "C" : r >= 40 && (c = "D"), { score: r, grade: c, counts: n, byCategory: s };
}
function ke(e) {
  return e === "localhost" || e === "127.0.0.1" || e === "[::1]" || e.endsWith(".local");
}
function we(e, n, s, i = 0, r = [], c = null, t = []) {
  const o = (n == null ? void 0 : n.headers) ?? [], u = (n == null ? void 0 : n.corsObservations) ?? [], p = ke(e.hostname), a = ce(e, o, u), d = le(e), l = ne(e), m = ge(r, p), f = [
    ...ve(e),
    ...a.findings,
    ...K(e, s),
    ...se(e),
    ...d.findings,
    ...m,
    ...B(e, s)
  ], h = new Set(t), A = f.filter((g) => !h.has(g.ruleId)).map((g) => ({
    ...g,
    verificationSteps: g.verificationSteps ?? ye(g)
  })), P = f.length - A.length;
  A.sort(
    (g, S) => N[g.severity] - N[S.severity]
  );
  const C = Ce(A);
  let $ = null;
  if (c) {
    const g = new Set(c.findingFingerprints), S = new Set(A.map(M));
    let x = 0;
    for (const k of A)
      g.has(M(k)) || (k.isNewSinceLastScan = !0, x++);
    let _ = 0;
    for (const k of g)
      S.has(k) || _++;
    $ = {
      previousScore: c.score,
      scoreDelta: C.score - c.score,
      previousScannedAt: c.scannedAt,
      newCount: x,
      resolvedCount: _
    };
  }
  const D = e.htmlSample.length + e.scripts.reduce(
    (g, S) => {
      var x;
      return g + S.contentSample.length + (((x = S.sourceMapVerified) == null ? void 0 : x.contentSample.length) ?? 0);
    },
    0
  );
  return {
    id: `audit-${Date.now()}`,
    url: e.url,
    origin: e.origin,
    hostname: e.hostname,
    protocol: e.protocol,
    title: e.title,
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    durationMs: i,
    collectDurationMs: e.collectDurationMs,
    score: C,
    diff: $,
    findings: A,
    ignoredRuleIds: t,
    ignoredCount: P,
    headers: o,
    cspBreakdown: a.cspBreakdown,
    cookies: s,
    detectedLibraries: d.libraries,
    discoveredEndpoints: l,
    thirdPartyOrigins: e.thirdPartyOrigins,
    stats: {
      scriptsScanned: e.scripts.length,
      inlineScripts: e.scripts.filter((g) => g.inline).length,
      externalScripts: e.scripts.filter((g) => !g.inline).length,
      lazyChunksScanned: e.scripts.filter(
        (g) => g.discoverySource !== "dom"
      ).length,
      sourceMapsVerified: e.scripts.filter(
        (g) => {
          var S;
          return (S = g.sourceMapVerified) == null ? void 0 : S.hasSourcesContent;
        }
      ).length,
      totalBytesAnalyzed: D,
      formsCount: e.forms.length,
      storageKeysCount: e.storageEntries.length,
      iframesCount: e.iframes.length,
      corsObservedCount: u.length,
      networkExchangesAnalyzed: r.length,
      headersCaptured: o.length > 0
    },
    snapshotSummary: {
      scripts: e.scripts.map((g) => {
        var S;
        return {
          src: g.src,
          inline: g.inline,
          discoverySource: g.discoverySource,
          hasIntegrity: g.hasIntegrity,
          sourceMapUrl: g.sourceMapUrl,
          sourceMapExposed: !!((S = g.sourceMapVerified) != null && S.hasSourcesContent),
          byteLength: g.byteLength
        };
      }),
      storageKeys: e.storageEntries.map((g) => ({
        storageType: g.storageType,
        key: g.key,
        size: g.size
      })),
      forms: e.forms,
      corsObservations: u
    }
  };
}
const T = "vibesec_origin_history", w = "vibesec_ignored_rules";
async function xe(e) {
  try {
    return ((await chrome.storage.local.get(w))[w] ?? {})[e] ?? [];
  } catch {
    return [];
  }
}
async function Pe(e, n, s) {
  try {
    const r = (await chrome.storage.local.get(w))[w] ?? {}, c = new Set(r[e] ?? []);
    return s ? c.add(n) : c.delete(n), r[e] = Array.from(c), await chrome.storage.local.set({ [w]: r }), r[e];
  } catch {
    return [];
  }
}
async function Te(e) {
  try {
    const s = (await chrome.storage.local.get(w))[w] ?? {};
    delete s[e], await chrome.storage.local.set({ [w]: s });
  } catch {
  }
}
async function _e(e) {
  try {
    return ((await chrome.storage.local.get(T))[T] ?? {})[e] ?? null;
  } catch {
    return null;
  }
}
async function Ee(e) {
  try {
    const s = (await chrome.storage.local.get(T))[T] ?? {};
    s[e.origin] = {
      score: e.score.score,
      scannedAt: e.scannedAt,
      findingFingerprints: e.findings.map(M)
    };
    const i = Object.entries(s);
    if (i.length > 40) {
      i.sort(
        (c, t) => c[1].scannedAt < t[1].scannedAt ? 1 : -1
      );
      const r = Object.fromEntries(i.slice(0, 40));
      await chrome.storage.local.set({ [T]: r });
    } else
      await chrome.storage.local.set({ [T]: s });
  } catch {
  }
}
const I = /* @__PURE__ */ new Map(), q = /* @__PURE__ */ new Map();
function L(e) {
  return `vibesec_net_${e}`;
}
function R(e) {
  return `vibesec_rep_${e}`;
}
async function W(e, n) {
  I.set(e, n);
  try {
    await chrome.storage.session.set({
      [L(e)]: n
    });
  } catch {
  }
}
async function V(e) {
  const n = I.get(e);
  if (n) return n;
  try {
    const i = (await chrome.storage.session.get(L(e)))[L(e)];
    if (i)
      return I.set(e, i), i;
  } catch {
  }
  return null;
}
async function Ie(e, n) {
  q.set(e, n);
  try {
    await chrome.storage.session.set({
      [R(e)]: n
    });
  } catch {
  }
}
async function qe(e) {
  const n = q.get(e);
  if (n) return n;
  try {
    const i = (await chrome.storage.session.get(R(e)))[R(e)];
    if (i)
      return q.set(e, i), i;
  } catch {
  }
  return null;
}
function Le(e) {
  return e ? e.length <= 10 ? `${e.slice(0, 2)}***` : `${e.slice(0, 6)}…${e.slice(-3)}` : "(vide)";
}
function Re(e, n) {
  const s = n.score.counts.critical, i = n.score.counts.high, r = s > 0 ? `${s}!` : n.score.grade, c = s > 0 ? "#ef4444" : i > 0 ? "#f97316" : n.score.score >= 85 ? "#10b981" : "#eab308";
  chrome.action.setBadgeText({ tabId: e, text: r }).catch(() => {
  }), chrome.action.setBadgeBackgroundColor({ tabId: e, color: c }).catch(() => {
  });
}
chrome.webRequest.onHeadersReceived.addListener(
  (e) => {
    if (e.tabId < 0) return;
    const n = (e.responseHeaders ?? []).map(
      (s) => ({
        name: s.name,
        value: s.value ?? ""
      })
    );
    if (e.type === "main_frame") {
      const s = n.filter((r) => r.name.toLowerCase() === "set-cookie").map((r) => r.value), i = {
        mainUrl: e.url,
        statusCode: e.statusCode,
        headers: n,
        setCookieHeaders: s,
        corsObservations: [],
        capturedAt: (/* @__PURE__ */ new Date()).toISOString()
      };
      W(e.tabId, i);
      return;
    }
    if (e.type === "xmlhttprequest") {
      const s = (t) => {
        var o;
        return (o = n.find((u) => u.name.toLowerCase() === t)) == null ? void 0 : o.value;
      }, i = s("access-control-allow-origin"), r = s("access-control-allow-credentials"), c = s("access-control-allow-methods");
      (i || r) && V(e.tabId).then((t) => {
        const o = t ?? {
          mainUrl: e.url,
          statusCode: 200,
          headers: [],
          setCookieHeaders: [],
          corsObservations: [],
          capturedAt: (/* @__PURE__ */ new Date()).toISOString()
        };
        o.corsObservations.length < 40 && (o.corsObservations.push({
          url: e.url,
          allowOrigin: i,
          allowCredentials: r,
          allowMethods: c,
          statusCode: e.statusCode
        }), W(e.tabId, o));
      });
    }
  },
  { urls: ["http://*/*", "https://*/*"] },
  ["responseHeaders"]
);
chrome.tabs.onRemoved.addListener((e) => {
  I.delete(e), q.delete(e), chrome.storage.session.remove([L(e), R(e)]).catch(() => {
  });
});
async function $e(e) {
  try {
    const s = await chrome.tabs.sendMessage(e, {
      type: "COLLECT_SNAPSHOT"
    });
    if (s != null && s.ok && s.snapshot)
      return s.snapshot;
  } catch {
  }
  await chrome.scripting.executeScript({
    target: { tabId: e },
    files: ["content.js"]
  });
  const n = await chrome.tabs.sendMessage(e, {
    type: "COLLECT_SNAPSHOT"
  });
  if (!(n != null && n.ok) || !n.snapshot)
    throw new Error(
      (n == null ? void 0 : n.error) || "Impossible de collecter l'instantané de la page."
    );
  return n.snapshot;
}
async function Oe(e) {
  try {
    return (await chrome.cookies.getAll({ url: e })).map((s) => ({
      name: s.name,
      domain: s.domain,
      path: s.path,
      secure: s.secure,
      httpOnly: s.httpOnly,
      sameSite: s.sameSite,
      expirationDate: s.expirationDate,
      session: s.session,
      valuePreview: Le(s.value),
      valueLength: s.value.length
    }));
  } catch {
    return [];
  }
}
async function H(e, n = []) {
  const s = Date.now();
  let i;
  if (typeof e == "number")
    i = await chrome.tabs.get(e);
  else {
    const [m] = await chrome.tabs.query({
      active: !0,
      currentWindow: !0
    });
    i = m;
  }
  if (!(i != null && i.id) || !i.url)
    throw new Error("Aucun onglet actif détecté.");
  if (!i.url.startsWith("http://") && !i.url.startsWith("https://"))
    throw new Error(
      `Les pages internes (${i.url.split(":")[0]}://) ne peuvent pas être analysées. Ouvre un site web http:// ou https://.`
    );
  const r = new URL(i.url).origin, [c, t, o, u, p] = await Promise.all([
    $e(i.id),
    V(i.id),
    Oe(i.url),
    _e(r),
    xe(r)
  ]), a = t && new URL(t.mainUrl).origin === new URL(c.url).origin ? t : null, d = Date.now() - s, l = we(
    c,
    a,
    o,
    d,
    n,
    u,
    p
  );
  return await Promise.all([Ie(i.id, l), Ee(l)]), Re(i.id, l), l;
}
chrome.runtime.onMessage.addListener(
  (e, n, s) => (e == null ? void 0 : e.type) === "RUN_AUDIT" ? (H(e.tabId, e.networkExchanges ?? []).then((i) => s({ ok: !0, report: i })).catch(
    (i) => s({
      ok: !1,
      error: i instanceof Error ? i.message : String(i)
    })
  ), !0) : (e == null ? void 0 : e.type) === "GET_LAST_REPORT" ? ((async () => {
    let i = e.tabId;
    if (typeof i != "number") {
      const [c] = await chrome.tabs.query({
        active: !0,
        currentWindow: !0
      });
      i = c == null ? void 0 : c.id;
    }
    if (typeof i != "number") {
      s({ ok: !0, report: null });
      return;
    }
    const r = await qe(i);
    s({ ok: !0, report: r });
  })().catch(() => s({ ok: !0, report: null })), !0) : (e == null ? void 0 : e.type) === "TOGGLE_IGNORE_RULE" ? (Pe(e.origin, e.ruleId, e.ignore).then(() => H(e.tabId)).then((i) => s({ ok: !0, report: i })).catch(
    (i) => s({
      ok: !1,
      error: i instanceof Error ? i.message : String(i)
    })
  ), !0) : (e == null ? void 0 : e.type) === "CLEAR_IGNORED_RULES" ? (Te(e.origin).then(() => H(e.tabId)).then((i) => s({ ok: !0, report: i })).catch(
    (i) => s({
      ok: !1,
      error: i instanceof Error ? i.message : String(i)
    })
  ), !0) : !1
);
