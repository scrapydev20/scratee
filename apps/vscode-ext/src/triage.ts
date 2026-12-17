/** Read-only Markdown triage summaries, served from a virtual document scheme. */

import * as vscode from 'vscode';
import { LogExtractionResult, compactJson } from './engine';

export const TRIAGE_SCHEME = 'scratee-triage';

/** Serves triage summaries; documents of a content provider are read-only. */
export class TriageDocuments implements vscode.TextDocumentContentProvider, vscode.Disposable {
  private readonly contents = new Map<string, string>();
  private readonly changed = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.changed.event;

  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.contents.get(uri.toString()) ?? '';
  }

  /** Stores `content` for the triage of `source` and returns its URI. */
  set(source: vscode.Uri, content: string): vscode.Uri {
    const name = source.path.split('/').pop() || 'log';
    const uri = vscode.Uri.from({
      scheme: TRIAGE_SCHEME,
      path: `/${name}.triage.md`,
      query: source.toString(),
    });
    this.contents.set(uri.toString(), content);
    this.changed.fire(uri);
    return uri;
  }

  forget(uri: vscode.Uri): void {
    this.contents.delete(uri.toString());
  }

  dispose(): void {
    this.changed.dispose();
    this.contents.clear();
  }
}

/** Lines of normalized failure context shown before truncating. */
const MAX_CONTEXT_LINES = 400;
/** Source line links listed per term before truncating. */
const MAX_LINE_LINKS = 12;

/** Renders the Markdown triage summary of a `focus_failures` extraction. */
export function renderTriage(
  source: vscode.Uri,
  result: LogExtractionResult,
  normalized: string,
  elapsedMs: number,
): string {
  const name = source.path.split('/').pop() || source.toString();
  const linkable = source.scheme === 'file';
  const out: string[] = [];

  out.push(`# SCRATEE triage: ${escapeMd(name)}`, '');
  out.push(
    `- **Lines:** ${result.processed_lines.toLocaleString('en-US')} failure-context lines of ` +
      `${result.total_lines.toLocaleString('en-US')} (failure markers ±3 lines)`,
    `- **Terms:** ${result.terms.length}`,
    `- **JSON lines unwrapped:** ${result.json_lines_detected} · **ANSI stripped:** ${result.ansi_stripped ? 'yes' : 'no'}`,
    `- **Engine:** scratee-core ${result.engine_version}, profile \`${result.profile}\`, ${elapsedMs.toFixed(1)} ms, local`,
    '',
  );

  if (result.processed_lines === 0) {
    out.push('No failure markers (error, fatal, panic, exception, timeout, …) were found in this log.', '');
    return out.join('\n');
  }

  out.push('## Failure terms', '');
  if (result.terms.length === 0) {
    out.push('_No technical terms in the failure context._', '');
  } else {
    out.push('| # | Term | Kind | Count | Score | Lines |', '|--:|---|---|--:|--:|---|');
    result.terms.forEach((t, i) => {
      const shown = t.lines.slice(0, MAX_LINE_LINKS).map((n) => (linkable ? `[${n}](${lineLink(source, n)})` : `${n}`));
      const more = t.lines.length > MAX_LINE_LINKS ? ` +${t.lines.length - MAX_LINE_LINKS}` : '';
      out.push(
        `| ${i + 1} | ${codeSpan(t.term)} | \`${t.kind}\` | ${t.count} | ${t.score.toFixed(3)} | ${shown.join(', ')}${more} |`,
      );
    });
    out.push('');
  }

  const lines = normalized.split('\n');
  const excerpt = lines.slice(0, MAX_CONTEXT_LINES).join('\n');
  out.push(
    '## Failure context',
    '',
    '_Normalized: ANSI codes, timestamps, URLs, IDs and JSON wrappers removed._',
    '',
    fenced(excerpt, 'text'),
  );
  if (lines.length > MAX_CONTEXT_LINES) {
    out.push('', `_… ${lines.length - MAX_CONTEXT_LINES} more lines not shown._`);
  }
  out.push('', '## Compact JSON for AI', '', fenced(prettyCompact(result), 'json'), '');
  return out.join('\n');
}

function prettyCompact(result: LogExtractionResult): string {
  return JSON.stringify(JSON.parse(compactJson(result)), null, 2);
}

function lineLink(source: vscode.Uri, line: number): string {
  return source.with({ fragment: `L${line}` }).toString();
}

/** A code fence longer than any backtick run inside `body`. */
function fenced(body: string, lang: string): string {
  const longest = Math.max(2, ...(body.match(/`+/g) ?? []).map((m) => m.length));
  const fence = '`'.repeat(longest + 1);
  return `${fence}${lang}\n${body}\n${fence}`;
}

/** An inline code span safe inside a table cell. */
function codeSpan(text: string): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((m) => m.length));
  const ticks = '`'.repeat(longest + 1);
  const pad = text.startsWith('`') || text.endsWith('`') ? ' ' : '';
  return `${ticks}${pad}${text.replace(/\|/g, '\\|')}${pad}${ticks}`;
}

function escapeMd(text: string): string {
  return text.replace(/([\\`*_[\]#|<>])/g, '\\$1');
}
