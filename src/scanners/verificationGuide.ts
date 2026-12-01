import type { Category, Finding } from '../types/audit';

const RULE_VERIFICATION_STEPS: Record<string, string[]> = {
  'SEC-013': [
    'Ouvrir F12 -> Sources et rechercher la signature `service_role` dans les bundles listés.',
    'Ouvrir Supabase Dashboard -> Table Editor et vérifier que RLS est activé sur 100 % des tables.',
    'Après déplacement côté serveur, révoquer la clé dans Supabase Settings -> API.',
  ],
  'SEC-014': [
    'Ouvrir Supabase Dashboard -> Authentication -> Policies.',
    'Confirmer que chaque table publique possède une politique `SELECT/INSERT/UPDATE/DELETE` restrictive liée à `auth.uid()`.',
  ],
  'HDR-001': [
    'Ouvrir F12 -> Réseau -> sélectionner le document HTML principal -> En-têtes de réponse.',
    "Vérifier l'absence de `Content-Security-Policy` et tester votre future CSP avec `Content-Security-Policy-Report-Only` d'abord.",
  ],
  'HDR-002': [
    'Ouvrir F12 -> Réseau -> inspecter la valeur exacte de `Content-Security-Policy`.',
    "Valider la politique dans l'outil officiel CSP Evaluator de Google pour éliminer les directives contournables.",
  ],
  'HDR-005': [
    'Ouvrir F12 -> Réseau -> vérifier l’absence de `X-Frame-Options` et de `frame-ancestors` dans la CSP.',
    'Après ajout, vérifier que la page refuse d’être intégrée dans une page test locale avec `<iframe>`.',
  ],
  'COOKIE-001': [
    'Ouvrir F12 -> Application -> Cookies -> vérifier que la colonne `HttpOnly` est décochée.',
    'Dans F12 -> Console, taper `document.cookie` : si le nom du cookie apparaît, il est lisible par JavaScript.',
  ],
  'STOR-001': [
    'Ouvrir F12 -> Application -> Local Storage / Session Storage.',
    'Confirmer la présence du jeton JWT en clair et vérifier son remplacement par un cookie `HttpOnly` après correction.',
  ],
  'CFG-001': [
    'Ouvrir F12 -> Sources -> vérifier si les fichiers `.ts` / `.tsx` originaux apparaissent dans l’arborescence.',
    'Recompiler avec `sourcemap: false` et vérifier que l’arborescence source originale a disparu.',
  ],
  'API-001': [
    'Ouvrir F12 -> Réseau -> cliquer sur la requête API et inspecter l’onglet Réponse.',
    'Confirmer les champs superflus renvoyés et vérifier leur suppression après ajout du `select` / DTO serveur.',
  ],
  'SUP-001': [
    'Exécuter `npm audit` (ou `pnpm audit`) dans le terminal du projet pour lister les avis de sécurité exacts.',
    'Mettre à jour le paquet concerné dans `package.json` et relancer un build.',
  ],
  'BAAS-001': [
    'Ouvrir Firebase Console -> Firestore Database -> Onglet Rules (et Storage -> Rules).',
    'Vérifier qu’aucune règle ne contient `allow read, write: if true;`.',
  ],
};

const CATEGORY_FALLBACK_STEPS: Record<Category, string[]> = {
  secrets: [
    'Rechercher la clé/chaîne dans votre éditeur de code (VS Code / Cursor) pour localiser le fichier source.',
    'Déplacer le secret dans `.env` côté serveur (sans préfixe `NEXT_PUBLIC_` ou `VITE_`) et révoquer la clé exposée.',
  ],
  headers: [
    'Ouvrir F12 -> Réseau -> document principal -> En-têtes de réponse pour confirmer la valeur actuelle.',
    'Mettre à jour la configuration serveur/hébergeur (`vercel.json`, `next.config`, `netlify.toml`, Nginx) puis recharger.',
  ],
  cookies_storage: [
    'Ouvrir F12 -> Application -> Cookies / Storage pour observer l’état réel dans le navigateur.',
    'Appliquer les flags `HttpOnly`, `Secure`, `SameSite=Lax` côté serveur et vérifier après reconnexion.',
  ],
  dom_xss: [
    'Utiliser le bouton « Voir sur la page » (si disponible) ou rechercher le motif dans votre code source.',
    'Vérifier que toute donnée externe est échappée ou assainie (`DOMPurify.sanitize`) avant rendu.',
  ],
  transport_cors: [
    'Ouvrir F12 -> Réseau et filtrer par `http://` ou inspecter les en-têtes `Access-Control-Allow-*`.',
    'Forcer HTTPS / `wss://` et restreindre CORS à une liste blanche explicite d’origines.',
  ],
  config_leaks: [
    'Inspecter le code source généré (F12 -> Sources ou `#__NEXT_DATA__`) pour confirmer les données exposées.',
    'Filtrer côté serveur et désactiver les options de debug/source maps en production.',
  ],
  supply_chain: [
    'Vérifier vos dépendances externes dans `package.json` et balises `<script>`/`<link>` CDN.',
    'Mettre à jour vers la version corrigée et activer les attributs `integrity` (SRI) pour les CDN statiques.',
  ],
  api_runtime: [
    'Ouvrir F12 -> Réseau -> XHR/Fetch pour inspecter le corps JSON et les en-têtes renvoyés par l’endpoint.',
    'Appliquer un filtrage strict des champs retournés et masquer les erreurs internes en production.',
  ],
};

export function getVerificationSteps(finding: Finding): string[] {
  return (
    RULE_VERIFICATION_STEPS[finding.ruleId] ??
    CATEGORY_FALLBACK_STEPS[finding.category]
  );
}
