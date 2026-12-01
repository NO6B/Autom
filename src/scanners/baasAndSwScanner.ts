import type { CookieSnapshot, Finding, PageSnapshot } from '../types/audit';

function isLocalhostHost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname.endsWith('.local')
  );
}

export function scanBaasAuthAndSw(
  snapshot: PageSnapshot,
  cookies: CookieSnapshot[]
): Finding[] {
  const findings: Finding[] = [];
  const isLocal = isLocalhostHost(snapshot.hostname);
  const isHttps = snapshot.protocol === 'https:';

  const allTextSources: Array<{ label: string; text: string }> = [
    { label: 'HTML Document', text: snapshot.htmlSample },
  ];
  snapshot.scripts.forEach((s, i) => {
    if (s.contentSample) {
      allTextSources.push({
        label: s.src || `Script inline #${i + 1}`,
        text: s.contentSample,
      });
    }
  });
  if (snapshot.globalHints.nextDataSample) {
    allTextSources.push({
      label: '#__NEXT_DATA__',
      text: snapshot.globalHints.nextDataSample,
    });
  }

  // 1. Service Worker cache audit
  for (const sw of snapshot.serviceWorkers) {
    if (!sw.contentSample) continue;
    const cachesResponses = /caches\.open|cache\.put\(|cacheFirst/i.test(
      sw.contentSample
    );
    const mentionsApiOrAuth = /\/api\/|\/auth\/|Authorization/i.test(
      sw.contentSample
    );
    const excludesApi =
      /pathname\.startsWith\(['"]\/api['"]\)|!.*\/api|networkOnly/i.test(
        sw.contentSample
      );

    if (cachesResponses && (!excludesApi || mentionsApiOrAuth)) {
      findings.push({
        id: `sw-cache-risk-${sw.scriptUrl}`,
        ruleId: 'SW-001',
        title: 'Service Worker actif : vérifier le caching des routes API/auth',
        category: 'cookies_storage',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-524',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: `Un Service Worker (${sw.scriptUrl}) met en cache des requêtes HTTP côté navigateur.`,
        impact:
          'Si les routes `/api/*` ou authentifiées ne sont pas explicitement exclues (NetworkOnly), des données utilisateur privées peuvent rester accessibles hors-ligne ou après déconnexion.',
        attackScenario:
          "1. Un utilisateur consulte son tableau de bord sur un ordinateur partagé, puis se déconnecte.\n2. Le Service Worker ayant mis en cache la réponse `/api/me` dans Cache Storage, la personne suivante peut inspecter le Cache Storage du navigateur ou charger la page hors-ligne et revoir les données précédentes.",
        evidence: `Service Worker : ${sw.scriptUrl} | Scope : ${sw.scope}`,
        location: sw.scriptUrl,
        remediation:
          'Exclus explicitement `/api/`, `/auth/` et toute requête contenant un header `Authorization` du cache du Service Worker, et vide les caches à la déconnexion.',
        aiPrompt: `Vérifie mon Service Worker (${sw.scriptUrl}) pour t'assurer qu'il exclut strictement toutes les routes \`/api/\`, \`/auth/\` et réponses authentifiées du cache.`,
      });
    }
  }

  // 2. Firebase detection & Security Rules check
  for (const src of allTextSources) {
    const fbMatch = src.text.match(
      /https:\/\/[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasestorage\.app|[a-z0-9-]+\.appspot\.com/i
    );
    if (fbMatch) {
      findings.push({
        id: 'baas-firebase-rules',
        ruleId: 'BAAS-001',
        title: 'Configuration Firebase exposée — Vérifier Firestore / Storage Rules',
        category: 'config_leaks',
        severity: 'info',
        confidence: 'high',
        cwe: 'CWE-284',
        owasp: 'A01:2021 Broken Access Control',
        summary: `Une configuration Firebase (${fbMatch[0]}) est présente côté client.`,
        impact:
          'En vibe-coding, l’erreur la plus fréquente est de laisser les règles Firestore/Realtime DB/Storage en mode test (`allow read, write: if true;`), ce qui ouvre toute la base en écriture/lecture publique.',
        attackScenario:
          "1. L'attaquant récupère l'identifiant du projet (`projectId` / `databaseURL`) dans le code JS.\n2. Il interroge directement l'API REST publique de Firestore ou Realtime Database depuis son poste.\n3. Si les Security Rules sont en mode test ou permissives, il télécharge ou modifie toutes les collections sans passer par ton application.",
        evidence: `Référence détectée : ${fbMatch[0]} (dans ${src.label})`,
        location: src.label,
        remediation:
          'Vérifie dans la console Firebase que tes Firestore/Storage Rules exigent `request.auth != null && request.auth.uid == userId`.',
        aiPrompt:
          'Audite mes fichiers `firestore.rules` et `storage.rules` pour bloquer tout accès public non authentifié et restreindre chaque document à `request.auth.uid == resource.data.userId`.',
      });
      break;
    }
  }

  // 3. NextAuth / Auth.js / BetterAuth checks
  if (isHttps && !isLocal) {
    const insecureAuthCookies = cookies.filter((c) =>
      /^(?:next-auth\.session-token|authjs\.session-token|better-auth\.session_token)$/i.test(
        c.name
      )
    );
    if (insecureAuthCookies.length > 0) {
      findings.push({
        id: 'baas-auth-cookie-prefix',
        ruleId: 'BAAS-002',
        title: `Cookie de session Auth (${insecureAuthCookies[0].name}) sans préfixe __Secure-`,
        category: 'cookies_storage',
        severity: 'medium',
        confidence: 'high',
        cwe: 'CWE-614',
        owasp: 'A07:2021 Identification and Authentication Failures',
        summary: `Le cookie \`${insecureAuthCookies[0].name}\` n'utilise pas le préfixe \`__Secure-\` ou \`__Host-\` en HTTPS.`,
        impact:
          'Sans préfixe `__Secure-`/`__Host-`, un sous-domaine compromis ou une origine HTTP peut potentiellement écraser le cookie de session (session fixation).',
        attackScenario:
          "Un sous-domaine moins sécurisé ou une connexion HTTP interceptée pourrait définir un cookie portant exactement le même nom de session afin de forcer la victime à utiliser un identifiant connu de l'attaquant.",
        evidence: `Cookie : ${insecureAuthCookies.map((c) => c.name).join(', ')}`,
        remediation:
          'Active `useSecureCookies: true` (NextAuth/Auth.js) ou vérifie que `BETTER_AUTH_URL` / `NEXTAUTH_URL` commence bien par `https://`.',
        aiPrompt:
          'Vérifie ma configuration NextAuth / Auth.js / BetterAuth pour activer les cookies préfixés `__Secure-` en production HTTPS.',
      });
    }

    for (const src of allTextSources) {
      if (
        /NEXTAUTH_URL["']?\s*[:=]\s*["']http:\/\/localhost/i.test(src.text)
      ) {
        findings.push({
          id: 'baas-nextauth-localhost',
          ruleId: 'BAAS-002',
          title: 'NEXTAUTH_URL configurée sur localhost en production',
          category: 'config_leaks',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-489',
          owasp: 'A05:2021 Security Misconfiguration',
          summary: 'Référence à `NEXTAUTH_URL=http://localhost...` détectée dans un environnement distant.',
          impact:
            'Casse les callbacks OAuth et peut provoquer des redirections vers localhost après connexion.',
          attackScenario:
            "Après la connexion OAuth, l'utilisateur est redirigé vers `http://localhost:...`. S'il a un service local ou un outil sur ce port, le jeton ou le code d'autorisation dans l'URL peut lui être transmis en local.",
          evidence: `Détecté dans ${src.label}`,
          location: src.label,
          remediation:
            'Définis `NEXTAUTH_URL` avec l’URL HTTPS publique exacte dans tes variables d’environnement de production.',
          aiPrompt:
            'Vérifie la configuration `NEXTAUTH_URL` / `AUTH_URL` pour utiliser l’URL HTTPS de production au lieu de localhost.',
        });
        break;
      }
    }
  }

  // 4. Clerk / Auth0 checks
  for (const src of allTextSources) {
    const clerkMatch = src.text.match(/\bpk_(live|test)_[A-Za-z0-9]{20,}\b/);
    if (clerkMatch) {
      const isTestInProd = clerkMatch[1] === 'test' && !isLocal;
      findings.push({
        id: 'baas-clerk-check',
        ruleId: 'BAAS-003',
        title: isTestInProd
          ? 'Clé Clerk de TEST (pk_test_) utilisée en production'
          : 'Authentification Clerk détectée — Vérifier la validation JWT côté API',
        category: 'config_leaks',
        severity: isTestInProd ? 'medium' : 'info',
        confidence: 'high',
        cwe: 'CWE-287',
        owasp: 'A07:2021 Identification and Authentication Failures',
        summary: isTestInProd
          ? 'Une clé publique Clerk de développement (`pk_test_`) est active sur un domaine public.'
          : 'Clerk est détecté côté client (`pk_live_`).',
        impact: isTestInProd
          ? 'Environnement de test exposé en production (limites d’utilisateurs, emails dev, bypass possibles).'
          : 'Assure-toi que chaque route API backend appelle `auth()` / vérifie le token Clerk côté serveur.',
        attackScenario: isTestInProd
          ? "Les instances Clerk de développement acceptent parfois des comptes de test simplifiés ou des redirections locales non durcies."
          : "Même avec Clerk côté frontend qui masque les pages, si une route `/api/...` oublie de vérifier la session côté serveur, un attaquant peut l'appeler directement sans être connecté.",
        evidence: `Clé publique détectée dans ${src.label}`,
        location: src.label,
        remediation: isTestInProd
          ? 'Passe aux clés Clerk Production (`pk_live_` / `sk_live_`) sur ton déploiement.'
          : 'Vérifie que toutes tes routes `/api/*` protégées valident `auth().userId` côté serveur.',
        aiPrompt:
          'Vérifie que toutes mes routes API backend vérifient l’utilisateur authentifié Clerk côté serveur (`auth().userId`) et que les clés de production sont utilisées.',
      });
      break;
    }
  }

  // 5. Exposed Dev/Admin/Swagger/Studio routes in production
  if (!isLocal) {
    const devRouteMatch = allTextSources
      .map((s) => ({
        label: s.label,
        match: s.text.match(
          /['"`](\/(?:swagger|api-docs|graphiql|playground|prisma-studio|_debug|__debug__))['"`]/i
        ),
      }))
      .find((x) => Boolean(x.match));

    if (devRouteMatch?.match) {
      findings.push({
        id: 'cfg-exposed-dev-routes',
        ruleId: 'CFG-005',
        title: `Route d'outil dev / documentation détectée (${devRouteMatch.match[1]})`,
        category: 'config_leaks',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-489',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: `Une référence vers \`${devRouteMatch.match[1]}\` est présente dans le code client en production.`,
        impact:
          'Si cette interface (Swagger, GraphiQL, debug) est accessible sans authentification, elle expose toute la cartographie de ton API.',
        attackScenario:
          "1. Un visiteur repère la route `/swagger` ou `/graphiql` dans le code frontend et l'ouvre dans son navigateur.\n2. Il obtient la liste complète de tous les endpoints, paramètres attendus et parfois des boutons « Try it out » pour tester des requêtes directement.",
        evidence: `Route : ${devRouteMatch.match[1]} (dans ${devRouteMatch.label})`,
        location: devRouteMatch.label,
        remediation:
          'Désactive Swagger/GraphiQL/routes de debug en production ou protège-les par authentification admin.',
        aiPrompt: `Protège ou désactive la route ${devRouteMatch.match[1]} en production afin qu'elle ne soit pas accessible publiquement.`,
      });
    }
  }

  return findings;
}
