/** The `SCRATEE` sidebar: ranked terms, each expandable into occurrences. */

import * as vscode from 'vscode';
import { ExtractionResult, LogExtractionResult, TermKind } from './engine';

export type Mode = 'text' | 'log';

export interface TermOccurrence {
  range: vscode.Range;
  /** `false` for a whole-line fallback (log terms that could not be located). */
  exact: boolean;
}

export interface TermEntry {
  term: string;
  normalized: string;
  kind: TermKind;
  score: number;
  count: number;
  /** 1-indexed source lines (log mode only). */
  lines?: number[];
  occurrences: TermOccurrence[];
}

/** One extraction of one document version. */
export interface Analysis {
  document: vscode.TextDocument;
  version: number;
  mode: Mode;
  result: ExtractionResult | LogExtractionResult;
  terms: TermEntry[];
  elapsedMs: number;
}

/** Codicon per kind, tinted with the kind's highlight color. */
const KIND_ICONS: Record<TermKind, string> = {
  cve_id: 'shield',
  standard_id: 'book',
  error_code: 'error',
  function_symbol: 'symbol-method',
  identifier: 'symbol-variable',
  acronym: 'symbol-key',
};

/** `cve_id` → `cveId`, the key used in contributed color ids. */
export function kindColorKey(kind: TermKind): string {
  return kind.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
}

/** Occurrences listed per term; the rest are summarized in one row. */
const MAX_OCCURRENCE_ROWS = 500;

type Node =
  | { type: 'term'; entry: TermEntry; rank: number; id: string }
  | { type: 'occurrence'; entry: TermEntry; occurrence: TermOccurrence; id: string }
  | { type: 'more'; hidden: number; id: string };

export class TermTreeProvider implements vscode.TreeDataProvider<Node> {
  private analysis: Analysis | undefined;
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;

  setAnalysis(analysis: Analysis | undefined): void {
    this.analysis = analysis;
    this.changed.fire();
  }

  getChildren(node?: Node): Node[] {
    const analysis = this.analysis;
    if (!analysis) return [];
    if (!node) {
      return analysis.terms.map((entry, i) => ({ type: 'term', entry, rank: i + 1, id: termId(entry) }));
    }
    if (node.type !== 'term') return [];
    const shown = node.entry.occurrences.slice(0, MAX_OCCURRENCE_ROWS);
    const rows: Node[] = shown.map((occurrence, i) => ({
      type: 'occurrence',
      entry: node.entry,
      occurrence,
      id: `${node.id}#${i}`,
    }));
    const hidden = node.entry.occurrences.length - shown.length;
    if (hidden > 0) rows.push({ type: 'more', hidden, id: `${node.id}#more` });
    return rows;
  }

  getTreeItem(node: Node): vscode.TreeItem {
    const document = this.analysis?.document;
    switch (node.type) {
      case 'term':
        return this.termItem(node.entry, node.rank, node.id, document);
      case 'occurrence':
        return occurrenceItem(node.occurrence, node.id, document);
      case 'more': {
        const item = new vscode.TreeItem(`… ${node.hidden} more occurrences`);
        item.id = node.id;
        return item;
      }
    }
  }

  private termItem(entry: TermEntry, rank: number, id: string, document?: vscode.TextDocument): vscode.TreeItem {
    const many = entry.occurrences.length > 1;
    const item = new vscode.TreeItem(
      entry.term,
      many ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None,
    );
    item.id = id;
    item.description = `${entry.kind} · ×${entry.count} · ${entry.score.toFixed(3)}`;
    item.iconPath = new vscode.ThemeIcon(
      KIND_ICONS[entry.kind],
      new vscode.ThemeColor(`scratee.${kindColorKey(entry.kind)}Underline`),
    );
    item.contextValue = 'scratee.term';

    const tip = new vscode.MarkdownString();
    tip.appendMarkdown(`**#${rank}** `);
    tip.appendText(entry.term);
    tip.appendMarkdown(`\n\n| | |\n|---|---|\n`);
    tip.appendMarkdown(`| kind | \`${entry.kind}\` |\n`);
    tip.appendMarkdown(`| score | ${entry.score.toFixed(4)} |\n`);
    tip.appendMarkdown(`| count | ${entry.count} |\n`);
    tip.appendMarkdown(`| tag | \`${entry.normalized.replace(/[`|]/g, '')}\` |\n`);
    if (entry.lines) {
      const lines = entry.lines.slice(0, 20).join(', ') + (entry.lines.length > 20 ? ', …' : '');
      tip.appendMarkdown(`| lines | ${lines} |\n`);
    }
    item.tooltip = tip;

    const first = entry.occurrences[0];
    if (first && document) {
      item.command = revealCommand(document.uri, first.range);
    }
    return item;
  }
}

function occurrenceItem(occurrence: TermOccurrence, id: string, document?: vscode.TextDocument): vscode.TreeItem {
  const { start } = occurrence.range;
  const item = new vscode.TreeItem(`Ln ${start.line + 1}, Col ${start.character + 1}`);
  item.id = id;
  item.iconPath = new vscode.ThemeIcon(occurrence.exact ? 'debug-stackframe-dot' : 'list-flat');
  if (document && start.line < document.lineCount) {
    item.description = snippet(document.lineAt(start.line).text, occurrence.exact ? start.character : 0);
    item.command = revealCommand(document.uri, occurrence.range);
  }
  if (!occurrence.exact) item.tooltip = 'Found on this line by the log normalizer; exact column not available.';
  return item;
}

function revealCommand(uri: vscode.Uri, range: vscode.Range): vscode.Command {
  return { title: 'Reveal', command: 'scratee.reveal', arguments: [uri, range] };
}

function termId(entry: TermEntry): string {
  return `${entry.kind}:${entry.normalized}`;
}

/** Up to ~70 characters of `line` around column `at`, trimmed. */
function snippet(line: string, at: number): string {
  const width = 70;
  const from = Math.max(0, Math.min(at - 20, line.length - width));
  const text = line.slice(from, from + width).replace(/\s+/g, ' ').trim();
  return (from > 0 ? '…' : '') + text + (from + width < line.length ? '…' : '');
}
