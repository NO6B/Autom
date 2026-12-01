import type { CookieSnapshot, Finding, PageSnapshot } from '../types/audit';

const SENSITIVE_COOKIE_NAME_RE =
  /(sess|sid|session|token|jwt|auth|access|refresh|next-auth|sb-|supabase|__host|connect\.sid|phpsessid|jsessionid|csrf|xsrf|user|account)/i;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/;

const SENSITIVE_STORAGE_KEY_RE =
  /(token|jwt|auth|session|access_token|refresh_token|secret|password|passwd|api_key|apikey|private|credit|card|cvv|supabase\.auth)/i;

export function scanCookiesAndStorage(
  snapshot: PageSnapshot,
  cookies: CookieSnapshot[]
): Finding[] {
  const findings: Finding[] = [];
  const isHttps = snapshot.protocol === 'https:';

  for (const cookie of cookies) {
    const isSensitive = SENSITIVE_COOKIE_NAME_RE.test(cookie.name);
    const isJwtValue = JWT_RE.test(cookie.valuePreview);

    if ((isSensitive || isJwtValue) && !cookie.httpOnly) {
      findings.push({
        id: `cookie-no-httponly-${cookie.name}`,
        ruleId: 'COOKIE-001',
        title: `Cookie sensible "${cookie.name}" sans attribut HttpOnly`,
        category: 'cookies_storage',
        severity: isJwtValue || /sess|auth|token|jwt|sid/i.test(cookie.name) ? 'high' : 'medium',
        confidence: 'high',
        cwe: 'CWE-1004',
        owasp: 'A07:2021 Identification and Authentication Failures',
        summary: `Le cookie \`${cookie.name}\` est accessible via \`document.cookie\` en JavaScript car le flag \`HttpOnly\` est absent.`,
        impact:
          "En cas de faille XSS (ou script tiers compromis), un attaquant peut lire et voler ce cookie de session/token en une ligne de JS.",
        attackScenario:
          "1. Si un attaquant parvient à exécuter du JS sur ta page (XSS ou script tiers piraté), son code lit simplement `document.cookie`.\n2. Il envoie la valeur du cookie de session à son serveur et usurpe le compte de la victime sans connaître son mot de passe.",
        evidence: `Cookie: ${cookie.name} | Domain: ${cookie.domain} | HttpOnly: false | Secure: ${cookie.secure} | SameSite: ${cookie.sameSite}`,
        location: `Cookie "${cookie.name}"`,
        remediation:
          'Active `httpOnly: true` lors de la création de ce cookie côté serveur (sauf s’il s’agit strictement d’un cookie CSRF lu volontairement par le frontend).',
        codeExample: `Set-Cookie: ${cookie.name}=...; HttpOnly; Secure; SameSite=Lax; Path=/`,
        aiPrompt: `Configure le cookie "${cookie.name}" avec \`httpOnly: true\`, \`secure: true\` et \`sameSite: 'lax'\` côté serveur lors de l'authentification.`,
      });
    }

    if (isHttps && !cookie.secure) {
      findings.push({
        id: `cookie-no-secure-${cookie.name}`,
        ruleId: 'COOKIE-002',
        title: `Cookie "${cookie.name}" sans attribut Secure sur un site HTTPS`,
        category: 'cookies_storage',
        severity: isSensitive ? 'high' : 'medium',
        confidence: 'high',
        cwe: 'CWE-614',
        owasp: 'A02:2021 Cryptographic Failures',
        summary: `Le cookie \`${cookie.name}\` n'a pas l'attribut \`Secure\`.`,
        impact:
          'Le navigateur peut envoyer ce cookie en clair sur une requête HTTP non chiffrée (interception réseau possible).',
        attackScenario:
          "1. Sur un Wi-Fi public, un attaquant incite le navigateur de la victime à charger une ressource HTTP sur ton domaine (ex: image ou lien `http://`).\n2. Sans flag `Secure`, le navigateur attache automatiquement le cookie de session à cette requête en clair, permettant à l'attaquant de l'intercepter.",
        evidence: `Cookie: ${cookie.name} | Secure: false | URL: ${snapshot.origin}`,
        location: `Cookie "${cookie.name}"`,
        remediation: 'Ajoute `secure: true` à la configuration de ce cookie en production.',
        aiPrompt: `Ajoute l'attribut \`secure: true\` sur le cookie "${cookie.name}" en production (HTTPS).`,
      });
    }

    if (
      cookie.sameSite === 'no_restriction' ||
      cookie.sameSite === 'unspecified'
    ) {
      if (isSensitive) {
        findings.push({
          id: `cookie-weak-samesite-${cookie.name}`,
          ruleId: 'COOKIE-003',
          title: `Cookie "${cookie.name}" avec SameSite faible (${cookie.sameSite})`,
          category: 'cookies_storage',
          severity: cookie.sameSite === 'no_restriction' ? 'medium' : 'low',
          confidence: 'medium',
          cwe: 'CWE-1275',
          owasp: 'A01:2021 Broken Access Control',
          summary: `Le cookie \`${cookie.name}\` utilise \`SameSite=${cookie.sameSite}\`.`,
          impact:
            'Exposition accrue aux attaques CSRF (Cross-Site Request Forgery) si des requêtes modifiant des données ne vérient pas un token CSRF dédié.',
          attackScenario:
            "1. La victime est connectée sur ton site, puis visite un autre site contrôlé par l'attaquant.\n2. Ce site soumet automatiquement un formulaire caché vers ton endpoint (ex: changer l'email ou supprimer un élément).\n3. Avec `SameSite=None`, le navigateur joint automatiquement le cookie de session à la requête frauduleuse.",
          evidence: `Cookie: ${cookie.name} | SameSite: ${cookie.sameSite}`,
          location: `Cookie "${cookie.name}"`,
          remediation:
            'Utilise `SameSite=Lax` (ou `Strict`) sauf besoin explicite d’authentification cross-site (OAuth/iframe tiers).',
          aiPrompt: `Définis \`sameSite: 'lax'\` (ou 'strict') pour le cookie "${cookie.name}" afin de limiter les risques CSRF.`,
        });
      }
    }

    if (isSensitive && cookie.domain.startsWith('.')) {
      findings.push({
        id: `cookie-broad-domain-${cookie.name}`,
        ruleId: 'COOKIE-004',
        title: `Cookie sensible "${cookie.name}" partagé sur tous les sous-domaines (${cookie.domain})`,
        category: 'cookies_storage',
        severity: 'low',
        confidence: 'high',
        cwe: 'CWE-1004',
        owasp: 'A05:2021 Security Misconfiguration',
        summary: `Le cookie \`${cookie.name}\` définit \`Domain=${cookie.domain}\`.`,
        impact:
          'Tout sous-domaine (ex: blog, staging, docs) peut lire ou écraser ce cookie.',
        attackScenario:
          "Si un ancien sous-domaine oublié (`test.tonsite.com` ou un blog WordPress) présente une faille ou pointe vers un service abandonné, l'attaquant peut y lire ou forger des cookies valides pour ton application principale.",
        evidence: `Cookie: ${cookie.name} | Domain: ${cookie.domain}`,
        location: `Cookie "${cookie.name}"`,
        remediation:
          "Omets l'attribut `Domain` (host-only cookie) si le cookie n'a pas besoin d'être partagé entre sous-domaines.",
        aiPrompt: `Retire l'attribut Domain large (${cookie.domain}) sur le cookie "${cookie.name}" pour le restreindre à l'hôte exact.`,
      });
    }
  }

  // Storage (localStorage / sessionStorage) checks
  const jwtKeys: string[] = [];
  const sensitiveKeys: string[] = [];

  for (const entry of snapshot.storageEntries) {
    const hasJwt = JWT_RE.test(entry.rawValue);
    const hasSensitiveKeyName = SENSITIVE_STORAGE_KEY_RE.test(entry.key);

    if (hasJwt) {
      jwtKeys.push(`${entry.storageType}["${entry.key}"]`);
    } else if (hasSensitiveKeyName && entry.rawValue.length > 8) {
      sensitiveKeys.push(`${entry.storageType}["${entry.key}"]`);
    }
  }

  if (jwtKeys.length > 0) {
    findings.push({
      id: 'storage-jwt-exposed',
      ruleId: 'STOR-001',
      title: `Token JWT stocké dans le Web Storage (${jwtKeys.length} entrée(s))`,
      category: 'cookies_storage',
      severity: 'high',
      confidence: 'high',
      cwe: 'CWE-922',
      owasp: 'A07:2021 Identification and Authentication Failures',
      summary: `Un ou plusieurs JWT sont stockés dans \`localStorage\` / \`sessionStorage\` (${jwtKeys.slice(0, 4).join(', ')}).`,
      impact:
        'Contrairement aux cookies `HttpOnly`, tout code JavaScript exécuté sur la page (y compris via une faille XSS ou une dépendance npm/CDN compromise) peut lire `localStorage` et voler la session utilisateur.',
      attackScenario:
        "1. Tout script exécuté sur la page a un accès complet à `localStorage`.\n2. En cas de faille XSS ou d'une extension/librairie tierce compromise, le script lit la clé JWT en 1 appel et la transmet à l'attaquant, qui garde un accès permanent au compte tant que le token est valide.",
      evidence: `Clés détectées : ${jwtKeys.join(', ')}`,
      location: jwtKeys[0],
      remediation:
        'Privilégie des cookies `HttpOnly; Secure; SameSite=Lax` gérés côté serveur (ou BFF) plutôt que de stocker les tokens d’authentification dans `localStorage`.',
      aiPrompt: `Migre le stockage de mes tokens d'authentification (${jwtKeys.join(', ')}) hors de localStorage/sessionStorage vers des cookies HttpOnly, Secure et SameSite=Lax gérés côté serveur.`,
    });
  }

  if (sensitiveKeys.length > 0) {
    findings.push({
      id: 'storage-sensitive-keys',
      ruleId: 'STOR-002',
      title: `Données ou clés sensibles potentiellement stockées en localStorage/sessionStorage`,
      category: 'cookies_storage',
      severity: 'medium',
      confidence: 'medium',
      cwe: 'CWE-922',
      owasp: 'A04:2021 Insecure Design',
      summary: `Des clés nommées de façon sensible ont été trouvées dans le stockage navigateur : ${sensitiveKeys.slice(0, 5).join(', ')}.`,
      impact:
        'Ces données persistent en clair sur le poste client et sont lisibles par tout script JavaScript sur la même origine.',
      attackScenario:
        "1. Sur un ordinateur partagé ou via un script XSS, n'importe qui peut ouvrir DevTools -> Application -> Local Storage et lire ces valeurs en clair.\n2. Elles restent stockées même après la fermeture de l'onglet ou du navigateur.",
      evidence: `Clés : ${sensitiveKeys.join(', ')}`,
      location: sensitiveKeys[0],
      remediation:
        "Vérifie qu'aucun secret serveur, mot de passe ou donnée critique n'est persisté dans `localStorage`/`sessionStorage`.",
      aiPrompt: `Audite l'utilisation de localStorage/sessionStorage pour les clés (${sensitiveKeys.join(', ')}) et supprime tout secret ou donnée sensible qui devrait rester côté serveur.`,
    });
  }

  return findings;
}
