# VibeSec Auditor

Extension navigateur Manifest V3 (Chrome, Edge, Brave, Arc) conçue pour aider les développeurs **vibe-coding** à auditer passivement la sécurité de leurs sites web, comprendre chaque faille en détail et obtenir un prompt correctif prêt à copier dans leur assistant IA.

## Ce que l'extension analyse (audit passif défensif)

1. **Secrets & Clés API exposés côté client** (`src/scanners/secretsScanner.ts`)
   - Détection et décodage passif des JWT Supabase (`service_role` critique vs `anon` + rappel RLS)
   - Clés OpenAI (`sk-...`), Anthropic (`sk-ant-...`), Stripe (`sk_live_`, `sk_test_`), AWS (`AKIA...`), GitHub (`ghp_`, `github_pat_`), Google/Gemini (`AIza...`), SendGrid/Resend, webhooks Slack/Discord, clés privées PEM, URLs de bases de données avec identifiants
   - Variables publiques suspectes (`NEXT_PUBLIC_*_SECRET`, `VITE_*_PRIVATE`, etc.)
   - Masquage automatique des valeurs sensibles dans les preuves affichées

2. **En-têtes HTTP de sécurité & CORS** (`src/scanners/headersScanner.ts`)
   - `Content-Security-Policy` (absence ou directives permissives `'unsafe-inline'`, `'unsafe-eval'`, `*`, `frame-ancestors`, `object-src`)
   - `Strict-Transport-Security` (HSTS), `X-Frame-Options` (Clickjacking), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`
   - Divulgation de versions serveur (`Server`, `X-Powered-By`, `X-AspNet-Version`)
   - Observations CORS sur la page et les requêtes XHR/fetch (`Access-Control-Allow-Origin` / `Allow-Credentials`)

3. **Cookies & Stockage navigateur** (`src/scanners/cookiesScanner.ts`)
   - Vérification via `chrome.cookies` des flags `HttpOnly`, `Secure`, `SameSite`, et portée `Domain`
   - Détection de JWT et clés sensibles stockés dans `localStorage` / `sessionStorage`

4. **DOM, Transport & Fuites de configuration** (`src/scanners/domAndClientScanner.ts`)
   - HTTP non chiffré (hors `localhost`) et Mixed Content actif/passif
   - Formulaires (action `http://`, mot de passe sur HTTP, absence de token CSRF visible)
   - Liens externes `target="_blank"` sans `rel="noopener noreferrer"` (reverse tabnabbing)
   - Scripts/CSS externes sans attribut Subresource Integrity (`integrity`)
   - `<iframe>` sans attribut `sandbox`
   - Source Maps JavaScript exposées (`sourceMappingURL`)
   - Patterns JS à risque dans les scripts inline et same-origin (`eval`, `new Function`, `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `postMessage(..., '*')`)
   - Commentaires HTML sensibles et fuite de champs sensibles dans `#__NEXT_DATA__`

> **Note sur le périmètre :** L'extension réalise uniquement une inspection **passive** côté navigateur (aucune attaque active, fuzzing ou injection de payloads). Les failles purement backend (SQLi, IDOR, logique métier serveur) doivent être auditées directement sur le code source serveur.

## Installation dans Chrome / Brave / Edge

1. Construire l'extension :
   ```bash
   npm install
   npm run build
   ```
2. Ouvrir `chrome://extensions/` dans le navigateur.
3. Activer le **Mode développeur** (en haut à droite).
4. Cliquer sur **Charger l'extension non empaquetée** et sélectionner le dossier `dist/`.
5. Naviguer sur le site à auditer (ou recharger la page pour capturer tous les en-têtes HTTP) et cliquer sur l'icône **VibeSec Auditor**.

## Commandes

- `npm test` : exécute les tests unitaires Vitest des scanners
- `npm run typecheck` : vérifie les types TypeScript
- `npm run build` : compile l'UI React, le service worker et le content script dans `dist/`
