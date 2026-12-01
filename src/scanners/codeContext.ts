export interface MatchContext {
  line: number;
  column: number;
  snippet: string;
}

export function extractMatchContext(
  text: string,
  index: number,
  matchLength: number,
  maskReplacement?: string
): MatchContext {
  const safeIndex = Math.max(0, Math.min(index, text.length));
  let line = 1;
  let lastNewline = -1;

  for (let i = 0; i < safeIndex; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  const column = safeIndex - lastNewline;

  const winStart = Math.max(0, safeIndex - 65);
  const winEnd = Math.min(text.length, safeIndex + matchLength + 75);

  const before = text.slice(winStart, safeIndex);
  const matched = maskReplacement ?? text.slice(safeIndex, safeIndex + matchLength);
  const after = text.slice(safeIndex + matchLength, winEnd);

  const rawSnippet = `${winStart > 0 ? '…' : ''}${before}${matched}${after}${winEnd < text.length ? '…' : ''}`;
  const snippet = rawSnippet.replace(/\s+/g, ' ').trim();

  return { line, column, snippet };
}

export function shannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const c of counts.values()) {
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_RE =
  /^(?:your[_-]|example|placeholder|changeme|replace[_-]|dummy|test[_-]?key|xxxx|0000|1234|undefined|null|process\.env)/i;

export function isLikelyPlaceholderSecret(val: string): boolean {
  if (val.length < 16) return true;
  if (PLACEHOLDER_RE.test(val)) return true;
  if (/^(.)\1{6,}$/.test(val)) return true;
  // Ignore URLs, file paths, or spaces
  if (/^https?:\/\//i.test(val) || /\s/.test(val)) return true;
  // Ignore common UUIDs (not secrets by themselves)
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) {
    return true;
  }
  return false;
}
