import type { AuditReport, Severity } from '../types/audit';

const SEV_LABEL: Record<Severity, string> = {
  critical: 'CRITIQUE',
  high: 'ÉLEVÉE',
  medium: 'MOYENNE',
  low: 'FAIBLE',
  info: 'INFO',
};

const SARIF_LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

export function reportToMarkdown(report: AuditReport): string {
  const lines: string[] = [
    `# Rapport de Cybersécurité Pro — VibeSec Auditor`,
    ``,
    `- **Site analysé :** ${report.url}`,
    `- **Date :** ${new Date(report.scannedAt).toLocaleString('fr-FR')}`,
    `- **Score :** ${report.score.score}/100 (Note : **${report.score.grade}**)`,
    `- **Volume analysé :** ${(report.stats.totalBytesAnalyzed / 1024).toFixed(1)} KB (${report.stats.scriptsScanned} scripts) en ${report.durationMs} ms`,
    `- **Résumé :** ${report.score.counts.critical} Critique | ${report.score.counts.high} Élevée | ${report.score.counts.medium} Moyenne | ${report.score.counts.low} Faible | ${report.score.counts.info} Info`,
    ``,
    `---`,
    ``,
    `## Failles et observations détaillées (${report.findings.length})`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push(`Aucune faille passive détectée sur cette page.`);
  } else {
    for (const f of report.findings) {
      lines.push(`### [${SEV_LABEL[f.severity]}] ${f.title} (${f.ruleId})`);
      lines.push(
        `- **Catégorie :** ${f.category} | **Confiance :** ${f.confidence} | **CWE :** ${f.cwe} | **OWASP :** ${f.owasp}`
      );
      if (f.location) {
        const pos = f.line ? `:${f.line}${f.column ? `:${f.column}` : ''}` : '';
        lines.push(`- **Emplacement :** \`${f.location}${pos}\``);
      }
      lines.push(``);
      lines.push(`**Résumé :** ${f.summary}`);
      lines.push(``);
      lines.push(`**Impact :** ${f.impact}`);
      lines.push(``);
      lines.push(`**Exploitation pratique (pédagogique) :** ${f.attackScenario.replace(/\n/g, ' ')}`);
      lines.push(``);
      lines.push(`**Preuve observée :**`);
      lines.push('```');
      lines.push(f.evidence);
      lines.push('```');
      if (f.codeSnippet) {
        lines.push(`**Extrait de code :**`);
        lines.push('```js');
        lines.push(f.codeSnippet);
        lines.push('```');
      }
      lines.push(`**Correction :** ${f.remediation}`);
      if (f.codeExample) {
        lines.push('```');
        lines.push(f.codeExample);
        lines.push('```');
      }
      lines.push(`> **Prompt pour ton IA :** ${f.aiPrompt}`);
      lines.push(``);
    }
  }

  if (report.discoveredEndpoints.length > 0) {
    lines.push(`---`, ``, `## Endpoints & API découverts (${report.discoveredEndpoints.length})`, ``);
    for (const ep of report.discoveredEndpoints) {
      lines.push(`- \`[${ep.kind}]\` \`${ep.endpoint}\` *(depuis ${ep.source})*`);
    }
    lines.push(``);
  }

  return lines.join('\n');
}

export function reportToSarif(report: AuditReport): string {
  const uniqueRules = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      fullDescription: { text: string };
      help: { text: string };
      properties: { tags: string[] };
    }
  >();

  for (const f of report.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.summary },
        help: { text: `${f.remediation}\n\nAI Prompt: ${f.aiPrompt}` },
        properties: { tags: [f.category, f.cwe, f.owasp] },
      });
    }
  }

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VibeSec Auditor',
            version: '1.0.0',
            informationUri: 'https://owasp.org/www-project-top-ten/',
            rules: Array.from(uniqueRules.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: SARIF_LEVEL[f.severity],
          message: {
            text: `${f.summary} | Impact: ${f.impact} | Evidence: ${f.evidence}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.location || report.url,
                },
                region: f.line
                  ? {
                      startLine: f.line,
                      startColumn: f.column || 1,
                      snippet: f.codeSnippet ? { text: f.codeSnippet } : undefined,
                    }
                  : undefined,
              },
            },
          ],
          properties: {
            severity: f.severity,
            confidence: f.confidence,
            cwe: f.cwe,
            owasp: f.owasp,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function reportToSuperPrompt(report: AuditReport): string {
  const actionable = report.findings.filter((f) => f.severity !== 'info');
  if (actionable.length === 0) {
    return `Mon site ${report.url} a obtenu ${report.score.score}/100 (${report.score.grade}) sur VibeSec Auditor. Vérifie simplement que mes règles d'accès backend (auth, RLS, validation des entrées) sont bien en place.`;
  }

  const lines: string[] = [
    `Agis comme un expert en cybersécurité applicative. Voici le rapport d'audit de mon site (${report.url}, score actuel : ${report.score.score}/100). Corrige les ${actionable.length} problèmes ci-dessous dans mon code, par ordre de priorité :`,
    ``,
  ];

  actionable.slice(0, 15).forEach((f, idx) => {
    lines.push(
      `${idx + 1}. [${SEV_LABEL[f.severity]}] ${f.title} (${f.cwe})`
    );
    if (f.location) {
      lines.push(`   Emplacement : ${f.location}${f.line ? `:${f.line}` : ''}`);
    }
    lines.push(`   Preuve : ${f.evidence.replace(/\n/g, ' | ')}`);
    lines.push(`   Action demandée : ${f.aiPrompt}`);
    lines.push(``);
  });

  if (actionable.length > 15) {
    lines.push(
      `... et ${actionable.length - 15} autre(s) point(s) mineur(s). Commence par les plus critiques et explique-moi chaque modification.`
    );
  }

  return lines.join('\n');
}

export function downloadTextFile(
  filename: string,
  content: string,
  mimeType: string
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
