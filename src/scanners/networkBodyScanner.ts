import type { Finding, NetworkExchangeSample } from '../types/audit';

const SENSITIVE_JSON_KEY_RE =
  /"(password|passwordHash|hashedPassword|password_hash|salt|secretKey|privateKey|serviceRoleKey|resetToken|verificationToken|otpCode|ssn|creditCardNumber|cvv)"\s*:/gi;

const STACK_TRACE_RE =
  /(?:PrismaClient[A-Za-z]*Error|Sequelize[A-Za-z]*Error|SQLITE_ERROR|MongoServerError|Traceback \(most recent call last\)|node_modules\/[^\s"']+|at\s+[A-Za-z0-9_.]+\s+\([^\s)]+:\d+:\d+\)|SyntaxError:\s+Unexpected)/i;

const GRAPHQL_INTROSPECTION_RE =
  /"__schema"\s*:\s*\{[^}]*"(?:queryType|types)"/;

export function scanNetworkExchanges(
  exchanges: NetworkExchangeSample[],
  isLocalhost: boolean
): Finding[] {
  const findings: Finding[] = [];
  const seenKeys = new Set<string>();

  for (const ex of exchanges) {
    const body = ex.responseBodySample || '';

    // 1. Excessive Data Exposure in JSON API responses
    if (body) {
      const matchedFields = body.match(SENSITIVE_JSON_KEY_RE);
      if (matchedFields && matchedFields.length > 0) {
        const cleanFields = Array.from(
          new Set(matchedFields.map((m) => m.replace(/["':\s]/g, '')))
        );
        const dedup = `API-001:${ex.url}:${cleanFields.join(',')}`;
        if (!seenKeys.has(dedup)) {
          seenKeys.add(dedup);
          findings.push({
            id: `api-excessive-${seenKeys.size}`,
            ruleId: 'API-001',
            title: `Exposition de champs sensibles dans la réponse API (${cleanFields.slice(0, 3).join(', ')})`,
            category: 'api_runtime',
            severity: cleanFields.some((f) =>
              /password|secret|private|serviceRole|ssn|cvv/i.test(f)
            )
              ? 'critical'
              : 'high',
            confidence: 'high',
            cwe: 'CWE-213',
            owasp: 'API3:2023 Broken Object Property Level Authorization',
            summary: `La réponse JSON de \`${ex.method} ${ex.url}\` contient des propriétés sensibles (${cleanFields.join(', ')}).`,
            impact:
              'Même si ton interface graphique ne les affiche pas, tout utilisateur ou attaquant peut lire ces champs dans l’onglet Réseau.',
            attackScenario:
              "1. L'utilisateur ouvre simplement l'onglet Réseau (F12) pendant sa navigation normale.\n2. Il clique sur la requête API et consulte la réponse JSON brute qui contient les champs internes (`" + cleanFields.slice(0, 2).join('`, `') + "`) que l'interface cachait visuellement.",
            evidence: `${ex.method} ${ex.url} (${ex.status})\nChamps exposés : ${cleanFields.join(', ')}`,
            location: ex.url,
            remediation:
              'Utilise un DTO ou une clause `select` explicite côté backend (Prisma/Drizzle/SQL) pour ne retourner que les champs strictement nécessaires au client.',
            aiPrompt: `Sur l'endpoint ${ex.method} ${ex.url}, filtre la réponse JSON côté serveur (avec un DTO ou \`select\` explicite) pour ne jamais renvoyer les champs sensibles : ${cleanFields.join(', ')}.`,
          });
        }
      }

      // 2. Stack traces / DB errors leaked in API responses
      const stackMatch = body.match(STACK_TRACE_RE);
      if (stackMatch && (ex.status >= 400 || !isLocalhost)) {
        const dedup = `API-002:${ex.url}`;
        if (!seenKeys.has(dedup)) {
          seenKeys.add(dedup);
          findings.push({
            id: `api-stacktrace-${seenKeys.size}`,
            ruleId: 'API-002',
            title: `Fuite de stack trace / erreur technique serveur sur ${ex.status}`,
            category: 'api_runtime',
            severity: isLocalhost ? 'low' : 'medium',
            confidence: 'high',
            cwe: 'CWE-209',
            owasp: 'A05:2021 Security Misconfiguration',
            summary: `L'endpoint \`${ex.method} ${ex.url}\` expose des détails internes (stack trace, ORM ou chemins serveur).`,
            impact:
              'Révèle la structure des dossiers, la base de données/ORM utilisée et facilite la recherche de vecteurs d’attaque ciblés.',
            attackScenario:
              "1. En provoquant volontairement une erreur de saisie ou un type inattendu dans un formulaire/API, le serveur renvoie la trace d'erreur complète.\n2. L'attaquant découvre les chemins exacts des fichiers, le moteur SQL/ORM utilisé et la logique interne qui a échoué.",
            evidence: `${ex.method} ${ex.url} -> HTTP ${ex.status}\nExtrait : ${stackMatch[0].slice(0, 140)}`,
            location: ex.url,
            remediation:
              'En production, attrape les erreurs côté serveur, logue-les en interne et renvoie uniquement un message générique au client (ex: `{ error: "Internal Server Error" }`).',
            aiPrompt: `Ajoute un gestionnaire d'erreurs global sur ${ex.url} pour masquer les stack traces et détails ORM/DB en production et ne renvoyer qu'un message d'erreur générique.`,
          });
        }
      }

      // 3. GraphQL Introspection observed
      if (!isLocalhost && GRAPHQL_INTROSPECTION_RE.test(body)) {
        const dedup = `API-004:${ex.url}`;
        if (!seenKeys.has(dedup)) {
          seenKeys.add(dedup);
          findings.push({
            id: `api-graphql-introspection-${seenKeys.size}`,
            ruleId: 'API-004',
            title: 'Introspection GraphQL (__schema) active en production',
            category: 'api_runtime',
            severity: 'medium',
            confidence: 'high',
            cwe: 'CWE-200',
            owasp: 'A05:2021 Security Misconfiguration',
            summary: `Le serveur GraphQL (${ex.url}) a renvoyé son schéma complet via \`__schema\`.`,
            impact:
              'Permet de cartographier instantanément toutes les queries, mutations et types internes de ton API.',
            attackScenario:
              "1. L'attaquant envoie une requête standard d'introspection GraphQL vers l'endpoint.\n2. Le serveur répond avec la documentation complète de chaque table, champ et mutation (y compris d'éventuelles mutations admin oubliées).",
            evidence: `${ex.method} ${ex.url} contient "__schema"`,
            location: ex.url,
            remediation:
              'Désactive l’introspection GraphQL en production (`introspection: process.env.NODE_ENV !== "production"`).',
            aiPrompt: `Désactive l'introspection GraphQL en production sur ${ex.url}.`,
          });
        }
      }
    }

    // 4. Authenticated API response without Cache-Control: no-store / private
    if (ex.hasAuthRequestHeader && ex.status === 200) {
      const cc = (ex.responseCacheControl || '').toLowerCase();
      if (!cc.includes('no-store') && !cc.includes('private')) {
        const dedup = `API-003:${ex.url}`;
        if (!seenKeys.has(dedup)) {
          seenKeys.add(dedup);
          findings.push({
            id: `api-auth-cache-${seenKeys.size}`,
            ruleId: 'API-003',
            title: `Réponse API authentifiée sans Cache-Control: no-store / private`,
            category: 'api_runtime',
            severity: 'low',
            confidence: 'medium',
            cwe: 'CWE-524',
            owasp: 'A05:2021 Security Misconfiguration',
            summary: `La requête authentifiée vers \`${ex.url}\` n'interdit pas la mise en cache partagée.`,
            impact:
              'Des proxies ou navigateurs partagés pourraient conserver des données privées en cache.',
            attackScenario:
              "Sur un poste partagé ou derrière un proxy mal configuré, la réponse JSON contenant des informations personnelles reste stockée dans le cache et peut être relue après la session.",
            evidence: `${ex.method} ${ex.url} | Cache-Control: ${ex.responseCacheControl || '(absent)'}`,
            location: ex.url,
            remediation:
              'Ajoute `Cache-Control: no-store, private` sur les endpoints API retournant des données authentifiées.',
            aiPrompt: `Ajoute l'en-tête \`Cache-Control: no-store, private\` sur l'endpoint authentifié ${ex.url}.`,
          });
        }
      }
    }
  }

  return findings;
}
