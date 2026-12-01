import type { Confidence, Finding, PageSnapshot, Severity } from '../types/audit';
import {
  extractMatchContext,
  isLikelyPlaceholderSecret,
  shannonEntropy,
} from './codeContext';

interface SecretPattern {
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
  aiPrompt: string;
}

export function maskSecret(value: string): string {
  const clean = value.trim();
  if (clean.length <= 12) {
    return `${clean.slice(0, 3)}***${clean.slice(-2)}`;
  }
  return `${clean.slice(0, 8)}…${clean.slice(-4)} (${clean.length} chars)`;
}

function decodeJwt(
  jwt: string
): { header: Record<string, unknown>; payload: Record<string, unknown> } | null {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3) return null;
    const decodePart = (p: string) => {
      const base64 = p.replace(/-/g, '+').replace(/_/g, '/');
      const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
      return JSON.parse(atob(padded)) as Record<string, unknown>;
    };
    return { header: decodePart(parts[0]), payload: decodePart(parts[1]) };
  } catch {
    return null;
  }
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    ruleId: 'SEC-001',
    title: 'Clé API secrète OpenAI exposée côté client',
    severity: 'critical',
    confidence: 'high',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary:
      'Une clé secrète OpenAI (`sk-...` / `sk-proj-...`) a été détectée dans le code ou le stockage navigateur.',
    impact:
      "N'importe quel visiteur peut copier cette clé et consommer ton quota/crédit OpenAI à tes frais ou accéder à tes assistants/fichiers.",
    attackScenario:
      "1. Un visiteur ou un robot ouvre l'inspecteur réseau / les fichiers JS publics de ton site.\n2. Il repère la chaîne `sk-...` envoyée au navigateur.\n3. Il réutilise cette clé depuis son propre script pour appeler l'API OpenAI (génération de texte/images ou lecture des fichiers/assistants liés au projet), sur ta facturation.",
    remediation:
      'Révoque immédiatement cette clé sur platform.openai.com, crée une nouvelle clé et place tous les appels OpenAI dans une route API serveur.',
    aiPrompt:
      "Déplace mes appels à l'API OpenAI hors du code frontend vers une route API backend / Edge Function sécurisée utilisant `process.env.OPENAI_API_KEY` (sans préfixe NEXT_PUBLIC_ ou VITE_).",
  },
  {
    ruleId: 'SEC-002',
    title: 'Clé API secrète Anthropic (Claude) exposée côté client',
    severity: 'critical',
    confidence: 'high',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Une clé API Anthropic (`sk-ant-...`) est présente dans le bundle client.',
    impact:
      'Exposition directe de ton compte Anthropic à des abus financiers et fuites de données.',
    attackScenario:
      "1. Le bundle JS téléchargé par tout navigateur contient la clé `sk-ant-...`.\n2. Un tiers extrait la clé dans l'onglet Sources des DevTools.\n3. Il l'utilise en dehors de ton site pour consommer tes crédits API Anthropic sans aucune limite applicative.",
    remediation:
      'Révoque la clé dans la console Anthropic et déplace les appels API vers le serveur.',
    aiPrompt:
      'Supprime la clé Anthropic du frontend et crée un endpoint backend proxy pour appeler Anthropic avec une variable d’environnement serveur.',
  },
  {
    ruleId: 'SEC-003',
    title: 'Clé secrète Stripe Production exposée (sk_live / rk_live)',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g,
    cwe: 'CWE-798',
    owasp: 'A02:2021 Cryptographic Failures',
    summary:
      'Une clé secrète Stripe de production (`sk_live_` ou `rk_live_`) est exposée côté navigateur.',
    impact:
      'Un attaquant peut rembourser des paiements, lire les données clients, créer des transferts ou modifier tes produits Stripe.',
    attackScenario:
      "1. La clé `sk_live_` est lisible en clair dans le code frontend.\n2. Contrairement à `pk_live_`, une clé secrète donne accès en lecture/écriture à ton compte Stripe.\n3. Un attaquant peut lister tes clients, consulter les factures/emails, déclencher des remboursements ou créer des coupons de réduction à 100 %.",
    remediation:
      'Fais immédiatement une rotation de clé dans le Dashboard Stripe. Seule la clé publique (`pk_live_...`) doit exister côté frontend.',
    aiPrompt:
      'Retire immédiatement la clé Stripe secrète (sk_live_/rk_live_) du frontend et utilise uniquement `pk_live_` côté client avec des API routes serveur pour Stripe.',
  },
  {
    ruleId: 'SEC-004',
    title: 'Clé Stripe Test exposée côté client (sk_test)',
    severity: 'high',
    confidence: 'high',
    regex: /\bsk_test_[A-Za-z0-9]{16,}\b/g,
    cwe: 'CWE-798',
    owasp: 'A05:2021 Security Misconfiguration',
    summary: 'Une clé secrète Stripe de test (`sk_test_`) est présente côté frontend.',
    impact:
      'Révèle une architecture non sécurisée qui risque d’exposer la vraie `sk_live_` lors du passage en production.',
    attackScenario:
      "1. Quelqu'un extrait `sk_test_` du JS et manipule directement tes objets de test Stripe (clients, webhooks, paiements fictifs).\n2. Surtout, lors de la mise en production, le simple remplacement par `sk_live_` dans la même variable d'environnement exposera instantanément le vrai compte.",
    remediation:
      'Déplace toute utilisation de `sk_test_` / `STRIPE_SECRET_KEY` vers le backend uniquement.',
    aiPrompt:
      'Déplace les appels Stripe utilisant `sk_test_` vers une route backend sécurisée.',
  },
  {
    ruleId: 'SEC-005',
    title: 'Clé d’accès AWS (Access Key ID) exposée',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Un identifiant de clé IAM AWS (`AKIA...`) a été trouvé côté client.',
    impact:
      'Associé à la Secret Access Key, il permet de compromettre ton compte AWS (S3, EC2, RDS, facturation).',
    attackScenario:
      "1. Des bots surveillent en permanence les sites publics à la recherche de motifs `AKIA...`.\n2. Si la Secret Key associée est dans le même fichier, ils prennent le contrôle des permissions IAM de cette clé (téléchargement de buckets S3 privés, création de serveurs de minage à tes frais).",
    remediation:
      'Désactive et supprime cette clé dans AWS IAM immédiatement, puis utilise des rôles IAM ou URLs pré-signées générées côté serveur.',
    aiPrompt:
      'Supprime les clés AWS du frontend et génère des URLs pré-signées ou appels S3 uniquement depuis un backend authentifié.',
  },
  {
    ruleId: 'SEC-006',
    title: 'Token GitHub personnel ou OAuth exposé',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,})\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Un token GitHub (`ghp_` / `github_pat_`) est exposé publiquement.',
    impact:
      'Accès possible à tes dépôts privés, secrets CI/CD, code source et actions GitHub.',
    attackScenario:
      "1. Un attaquant récupère le token dans le code client.\n2. Il interroge l'API GitHub pour lister les dépôts accessibles et cloner ton code privé.\n3. S'il a les droits d'écriture, il peut pousser du code malveillant dans tes dépôts ou workflows.",
    remediation:
      'Révoque le token dans GitHub Settings -> Developer settings -> Personal access tokens.',
    aiPrompt:
      'Retire le token GitHub du code client et gère les appels API GitHub côté serveur.',
  },
  {
    ruleId: 'SEC-007',
    title: 'Chaîne de connexion Base de Données avec mot de passe exposée',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"'`<>]+:[^@\s"'`<>]+@[^\s"'`<>]+/gi,
    cwe: 'CWE-798',
    owasp: 'A02:2021 Cryptographic Failures',
    summary:
      'Une URI de base de données contenant utilisateur et mot de passe a été trouvée dans le code client.',
    impact:
      'Compromission totale de la base de données (lecture, suppression, vol de toutes les données utilisateurs).',
    attackScenario:
      "1. L'URI complète (hôte, port, utilisateur, mot de passe, nom de base) est lisible dans le navigateur.\n2. Si la base accepte les connexions publiques (fréquent sur les services cloud managés), un attaquant s'y connecte directement avec un client SQL/Mongo et exporte ou efface toutes les tables.",
    remediation:
      'Change immédiatement le mot de passe de la base de données et assure-toi que `DATABASE_URL` reste strictement côté serveur.',
    aiPrompt:
      'Retire la chaîne de connexion base de données du frontend, régénère les identifiants DB et vérifie que les requêtes DB passent uniquement par des API serveur.',
  },
  {
    ruleId: 'SEC-008',
    title: 'Clé privée cryptographique exposée dans le frontend',
    severity: 'critical',
    confidence: 'high',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    cwe: 'CWE-321',
    owasp: 'A02:2021 Cryptographic Failures',
    summary: 'Un bloc `-----BEGIN ... PRIVATE KEY-----` est présent côté client.',
    impact:
      'Permet d’usurper l’identité du serveur, signer des JWT/tokens frauduleux ou déchiffrer des communications.',
    attackScenario:
      "1. Un attaquant copie la clé privée depuis le bundle.\n2. Si cette clé signe tes jetons d'authentification (RS256) ou certifie un service, il peut générer lui-même des jetons valides pour n'importe quel compte administrateur.",
    remediation:
      'Révoque et régénère la paire de clés, et garde toute clé privée sur le serveur uniquement.',
    aiPrompt:
      'Supprime la clé privée du code client, régénère une nouvelle clé et déplace la signature/chiffrement côté backend.',
  },
  {
    ruleId: 'SEC-009',
    title: 'Clé API Google / Firebase / Gemini exposée côté client (AIza...)',
    severity: 'medium',
    confidence: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    cwe: 'CWE-200',
    owasp: 'A05:2021 Security Misconfiguration',
    summary: 'Une clé Google API (`AIza...`) est présente dans le bundle client.',
    impact:
      'Si elle donne accès à Gemini API ou des API Google Maps payantes sans restriction HTTP Referrer, elle peut être abusée à tes frais.',
    attackScenario:
      "1. Un tiers récupère la clé `AIza...` dans le code source de la page.\n2. Si tu n'as pas verrouillé la clé sur ton domaine exact dans Google Cloud Console, il l'intègre sur son propre site ou appelle Gemini API directement sur ton quota payant.",
    remediation:
      'Restreins cette clé par HTTP Referrer et API autorisées dans Google Cloud Console. Pour Gemini API, passe impérativement par un backend.',
    aiPrompt:
      "Vérifie l'usage de ma clé Google `AIza...` : si elle sert à Gemini API ou des API sensibles, déplace-la vers une route serveur ; sinon, ajoute des restrictions HTTP Referrer.",
  },
  {
    ruleId: 'SEC-010',
    title: 'Webhook Discord ou Slack exposé côté client',
    severity: 'high',
    confidence: 'high',
    regex: /https:\/\/(?:discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+|hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+)/g,
    cwe: 'CWE-798',
    owasp: 'A05:2021 Security Misconfiguration',
    summary: 'Une URL de webhook Discord ou Slack est exposée dans le navigateur.',
    impact:
      'N’importe qui peut spammer tes canaux internes, envoyer du phishing à ton équipe ou supprimer le webhook.',
    attackScenario:
      "1. Un visiteur lit l'URL du webhook dans le code JS.\n2. Il envoie des requêtes HTTP POST vers cette URL pour inonder ton canal Slack/Discord de faux messages ou de liens piégés destinés à ton équipe.",
    remediation:
      'Régénère le webhook et envoie les notifications depuis une route backend uniquement.',
    aiPrompt:
      'Déplace l’envoi vers le webhook Discord/Slack dans une route API serveur et régénère l’URL du webhook.',
  },
  {
    ruleId: 'SEC-011',
    title: 'Clé API SendGrid / Resend / Mailgun exposée',
    severity: 'high',
    confidence: 'high',
    regex: /\b(?:SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|re_[A-Za-z0-9]{20,}|key-[0-9a-zA-Z]{32})\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Une clé d’API d’envoi d’emails (SendGrid / Resend / Mailgun) a été détectée côté client.',
    impact:
      'Un tiers peut envoyer des emails de spam ou de phishing avec ton domaine et ruiner sa réputation.',
    attackScenario:
      "1. La clé du service d'emailing est extraite du navigateur.\n2. Un spammeur l'utilise pour envoyer des milliers d'emails frauduleux signés par ton propre domaine vérifié (SPF/DKIM), ce qui fait blacklister ton domaine.",
    remediation:
      'Révoque cette clé API et effectue les envois d’emails uniquement côté serveur.',
    aiPrompt:
      'Déplace l’envoi d’emails vers une route API backend et supprime la clé API du code frontend.',
  },
  {
    ruleId: 'SEC-012',
    title: 'Variable publique portant un nom de secret (NEXT_PUBLIC_ / VITE_)',
    severity: 'high',
    confidence: 'medium',
    regex: /\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|ADMIN_KEY|API_SECRET)\b/g,
    cwe: 'CWE-200',
    owasp: 'A05:2021 Security Misconfiguration',
    summary:
      'Une variable préfixée pour le navigateur (`NEXT_PUBLIC_` / `VITE_`) semble contenir un secret.',
    impact:
      'Toutes ces variables sont injectées en clair dans le bundle JS public.',
    attackScenario:
      "1. Au moment du build (Vite/Next.js), toute variable préfixée `VITE_` ou `NEXT_PUBLIC_` est remplacée littéralement par sa valeur dans le JavaScript public.\n2. Tout visiteur peut la lire simplement en inspectant les fichiers statiques du site.",
    remediation:
      'Supprime le préfixe `NEXT_PUBLIC_` / `VITE_` et utilise ces secrets uniquement côté serveur.',
    aiPrompt:
      'Audite toutes mes variables `NEXT_PUBLIC_*` / `VITE_*` contenant SECRET, PRIVATE, SERVICE_ROLE ou PASSWORD et déplace leur usage côté serveur.',
  },
  {
    ruleId: 'SEC-015',
    title: 'Clé API IA HuggingFace / Groq / Replicate exposée côté client',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:hf_[A-Za-z0-9]{28,}|gsk_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{28,})\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Un token IA (HuggingFace `hf_`, Groq `gsk_` ou Replicate `r8_`) est exposé côté navigateur.',
    impact:
      'Permet à tout visiteur d’exécuter des inférences payantes sur ton compte ou d’accéder à tes modèles privés.',
    attackScenario:
      "1. Un attaquant récupère le token dans le code client.\n2. Il l'utilise dans ses propres scripts pour exécuter des modèles payants ou télécharger tes datasets/modèles privés sur ton quota.",
    remediation:
      'Révoque le token et proxifie les appels IA via une route API serveur.',
    aiPrompt:
      'Supprime les tokens HuggingFace/Groq/Replicate du frontend et déplace les appels vers une route API backend.',
  },
  {
    ruleId: 'SEC-016',
    title: 'Clé secrète Clerk / Mapbox / Linear / Notion / Slack exposée',
    severity: 'critical',
    confidence: 'high',
    regex: /\b(?:sk_live_[A-Za-z0-9]{24,}|sk\.eyJ[A-Za-z0-9._-]{30,}|lin_api_[A-Za-z0-9]{30,}|ntn_[A-Za-z0-9]{30,}|xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,})\b/g,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    summary: 'Une clé secrète SaaS (Mapbox `sk.`, Linear, Notion ou Slack) a été trouvée dans le frontend.',
    impact:
      'Accès non autorisé à tes données SaaS internes, workspaces ou quotas.',
    attackScenario:
      "1. Le token SaaS est lu dans le code JS du navigateur.\n2. L'attaquant appelle directement l'API du fournisseur (Notion, Linear, Slack, Clerk) avec ce token pour lire tes pages internes, tickets ou comptes utilisateurs.",
    remediation:
      'Révoque immédiatement la clé dans le tableau de bord du fournisseur et passe par un backend.',
    aiPrompt:
      'Retire cette clé secrète SaaS du code client, régénère-la chez le fournisseur et déplace son utilisation côté serveur.',
  },
];

interface SearchSource {
  label: string;
  content: string;
}

const GENERIC_ASSIGNMENT_RE =
  /\b(?:api[_-]?secret|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|private[_-]?key|master[_-]?key|auth[_-]?secret|admin[_-]?password|db[_-]?password|supabase[_-]?service[_-]?role)\b\s*[:=]\s*["'`]([^"'`\s]{16,120})["'`]/gi;

export function scanSecrets(snapshot: PageSnapshot): Finding[] {
  const findings: Finding[] = [];
  const seenRuleAndEvidence = new Set<string>();

  const sources: SearchSource[] = [
    { label: 'HTML Document', content: snapshot.htmlSample },
  ];

  snapshot.scripts.forEach((script, idx) => {
    const label = script.src || `Script inline #${idx + 1}`;
    if (script.contentSample) {
      sources.push({
        label,
        content: script.contentSample,
      });
    }
    if (script.sourceMapVerified?.contentSample) {
      sources.push({
        label: `${label} (SourceMap .map)`,
        content: script.sourceMapVerified.contentSample,
      });
    }
  });

  if (snapshot.globalHints.nextDataSample) {
    sources.push({
      label: '#__NEXT_DATA__',
      content: snapshot.globalHints.nextDataSample,
    });
  }

  if (snapshot.globalHints.nuxtDataSample) {
    sources.push({
      label: '#__NUXT_DATA__',
      content: snapshot.globalHints.nuxtDataSample,
    });
  }

  for (const envObj of snapshot.globalHints.exposedEnvObjects) {
    sources.push({
      label: `#${envObj.name}`,
      content: envObj.preview,
    });
  }

  for (const st of snapshot.storageEntries) {
    sources.push({
      label: `${st.storageType}["${st.key}"]`,
      content: st.rawValue,
    });
  }

  // 1. Signature-based secret patterns
  for (const pattern of SECRET_PATTERNS) {
    for (const src of sources) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.regex.exec(src.content)) !== null) {
        const raw = match[0];
        const masked = maskSecret(raw);
        const dedupKey = `${pattern.ruleId}:${masked}`;
        if (seenRuleAndEvidence.has(dedupKey)) continue;
        seenRuleAndEvidence.add(dedupKey);

        const ctx = extractMatchContext(
          src.content,
          match.index,
          raw.length,
          masked
        );

        findings.push({
          id: `secret-${pattern.ruleId.toLowerCase()}-${seenRuleAndEvidence.size}`,
          ruleId: pattern.ruleId,
          title: pattern.title,
          category: 'secrets',
          severity: pattern.severity,
          confidence: pattern.confidence,
          cwe: pattern.cwe,
          owasp: pattern.owasp,
          summary: pattern.summary,
          impact: pattern.impact,
          attackScenario: pattern.attackScenario,
          evidence: `Extrait masqué : ${masked} (${src.label})`,
          location: src.label,
          line: ctx.line,
          column: ctx.column,
          codeSnippet: ctx.snippet,
          remediation: pattern.remediation,
          aiPrompt: pattern.aiPrompt,
        });

        if (seenRuleAndEvidence.size > 50) break;
      }
    }
  }

  // 2. Entropy-filtered generic secret assignments
  for (const src of sources) {
    GENERIC_ASSIGNMENT_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = GENERIC_ASSIGNMENT_RE.exec(src.content)) !== null) {
      const candidate = match[1];
      if (!candidate || isLikelyPlaceholderSecret(candidate)) continue;
      const entropy = shannonEntropy(candidate);
      if (entropy < 3.5) continue;

      const masked = maskSecret(candidate);
      const dedupKey = `SEC-017:${masked}`;
      if (seenRuleAndEvidence.has(dedupKey)) continue;
      seenRuleAndEvidence.add(dedupKey);

      const ctx = extractMatchContext(
        src.content,
        match.index,
        match[0].length,
        match[0].replace(candidate, masked)
      );

      findings.push({
        id: `secret-entropy-${seenRuleAndEvidence.size}`,
        ruleId: 'SEC-017',
        title: `Assignation de secret haute entropie détectée (entropie ${entropy.toFixed(2)})`,
        category: 'secrets',
        severity: 'high',
        confidence: 'medium',
        cwe: 'CWE-798',
        owasp: 'A07:2021 Identification and Authentication Failures',
        summary:
          'Une variable nommée comme un secret contient une chaîne aléatoire à haute entropie dans le code client.',
        impact:
          'Exposition potentielle d’un secret applicatif (JWT secret, clé HMAC, mot de passe admin ou clé API privée).',
        attackScenario:
          "1. En recherchant des mots-clés comme `secret` ou `private_key` dans le JS public, un analyste repère cette valeur aléatoire.\n2. Si c'est un secret de signature JWT ou une clé API backend, il peut forger des sessions ou accéder à tes endpoints privés.",
        evidence: `Valeur masquée : ${masked} | Entropie : ${entropy.toFixed(2)} bits/char`,
        location: src.label,
        line: ctx.line,
        column: ctx.column,
        codeSnippet: ctx.snippet,
        remediation:
          'Vérifie cette constante et déplace-la dans une variable d’environnement serveur si elle protège une ressource backend.',
        aiPrompt: `Audite la variable contenant le secret masqué ${masked} dans ${src.label} et déplace-la côté serveur si c'est un secret privé.`,
      });
    }
  }

  // 3. JWT Inspection (Supabase service_role, anon, alg:none)
  const jwtRegex = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
  let supabaseAnonNoted = false;

  for (const src of sources) {
    jwtRegex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = jwtRegex.exec(src.content)) !== null) {
      const jwt = match[0];
      const decoded = decodeJwt(jwt);
      if (!decoded) continue;

      const alg = String(decoded.header.alg ?? '').toLowerCase();
      const iss = String(decoded.payload.iss ?? '').toLowerCase();
      const role = String(decoded.payload.role ?? '').toLowerCase();
      const masked = maskSecret(jwt);
      const ctx = extractMatchContext(src.content, match.index, jwt.length, masked);

      if (alg === 'none') {
        const dedupKey = `JWT-NONE:${masked}`;
        if (!seenRuleAndEvidence.has(dedupKey)) {
          seenRuleAndEvidence.add(dedupKey);
          findings.push({
            id: `secret-jwt-none-${seenRuleAndEvidence.size}`,
            ruleId: 'SEC-018',
            title: 'JWT avec algorithme "none" non signé détecté',
            category: 'secrets',
            severity: 'critical',
            confidence: 'high',
            cwe: 'CWE-347',
            owasp: 'A07:2021 Identification and Authentication Failures',
            summary: 'Un token JWT utilise `"alg": "none"`, c’est-à-dire aucune signature cryptographique.',
            impact: 'N’importe qui peut forger ou modifier le contenu du JWT sans connaître de clé secrète.',
            attackScenario:
              "1. Un attaquant décode le JWT (simple Base64).\n2. Il modifie l'identifiant utilisateur ou ajoute `\"role\": \"admin\"` dans le payload tout en gardant `\"alg\": \"none\"`.\n3. Si le serveur accepte ce format sans vérifier l'algorithme, il se connecte en tant qu'administrateur sans mot de passe.",
            evidence: `Header JWT: ${JSON.stringify(decoded.header)} | ${masked}`,
            location: src.label,
            line: ctx.line,
            column: ctx.column,
            codeSnippet: ctx.snippet,
            remediation: 'Rejette strictement `alg: "none"` côté serveur et impose HS256/RS256/EdDSA avec vérification de signature.',
            aiPrompt: 'Vérifie la validation JWT côté serveur pour rejeter `alg: "none"` et forcer une liste blanche explicite d’algorithmes (ex: HS256 ou RS256).',
          });
        }
      }

      if (iss === 'supabase' && role === 'service_role') {
        const dedupKey = `SUPA-SVC:${masked}`;
        if (!seenRuleAndEvidence.has(dedupKey)) {
          seenRuleAndEvidence.add(dedupKey);
          findings.push({
            id: `secret-supabase-service-role-${seenRuleAndEvidence.size}`,
            ruleId: 'SEC-013',
            title: 'CRITIQUE : Clé Supabase "service_role" exposée dans le frontend !',
            category: 'secrets',
            severity: 'critical',
            confidence: 'high',
            cwe: 'CWE-798',
            owasp: 'A01:2021 Broken Access Control',
            summary:
              'Un JWT Supabase contenant `"role": "service_role"` a été détecté dans le code client.',
            impact:
              'La clé `service_role` contourne intégralement toutes les règles Row Level Security (RLS). Tout visiteur peut lire, modifier ou supprimer toute la base Supabase !',
            attackScenario:
              "1. L'attaquant inspecte tes requêtes réseau ou ton bundle JS et récupère l'URL Supabase + le JWT `service_role`.\n2. Il appelle l'API REST Supabase publique (`rest/v1/users`) depuis son navigateur avec ce JWT en header `apikey`/`Authorization`.\n3. Supabase désactive alors automatiquement toutes les protections RLS et lui donne un accès administrateur complet à toutes les tables et au Storage.",
            evidence: `JWT décodé : { iss: "supabase", role: "service_role" } | Extrait : ${masked} (${src.label})`,
            location: src.label,
            line: ctx.line,
            column: ctx.column,
            codeSnippet: ctx.snippet,
            remediation:
              'Révoque/régénère immédiatement la clé `service_role` dans Supabase Settings -> API. Utilise exclusivement `anon` côté navigateur avec RLS activé sur chaque table.',
            aiPrompt:
              'URGENT : Remplace immédiatement la clé Supabase `service_role` dans mon code frontend par `NEXT_PUBLIC_SUPABASE_ANON_KEY` / `VITE_SUPABASE_ANON_KEY`, déplace les opérations admin vers une Edge Function / API route serveur, et vérifie que RLS est activé sur toutes les tables.',
          });
        }
      } else if (iss === 'supabase' && role === 'anon' && !supabaseAnonNoted) {
        supabaseAnonNoted = true;
        findings.push({
          id: 'secret-supabase-anon-info',
          ruleId: 'SEC-014',
          title: 'Clé Supabase "anon" détectée — Vérifier Row Level Security (RLS)',
          category: 'secrets',
          severity: 'info',
          confidence: 'high',
          cwe: 'CWE-284',
          owasp: 'A01:2021 Broken Access Control',
          summary:
            'Une clé publique Supabase (`role: "anon"`) est utilisée côté client (normal pour Supabase), mais cela rend la sécurité dépendante de tes politiques RLS.',
          impact:
            'Si une seule table Supabase n’a pas RLS activé, n’importe qui peut la lire ou l’écrire directement avec cette clé `anon`.',
          attackScenario:
            "1. La clé `anon` étant publique par conception, un attaquant peut interroger directement l'API Supabase en dehors de ton interface.\n2. S'il trouve une table où RLS a été oublié (fréquent lors d'une création rapide), il lit ou modifie toutes les lignes de cette table sans passer par ton UI.",
          evidence: `JWT Supabase role="anon" détecté dans ${src.label}`,
          location: src.label,
          line: ctx.line,
          column: ctx.column,
          remediation:
            'Vérifie dans le Supabase SQL Editor que `ENABLE ROW LEVEL SECURITY` et des `CREATE POLICY` strictes sont en place sur 100% des tables.',
          aiPrompt:
            'Génère une migration SQL Supabase qui vérifie que RLS (Row Level Security) est activé sur toutes mes tables et ajoute des politiques strictes basées sur `auth.uid() = user_id`.',
        });
      }
    }
  }

  return findings;
}
