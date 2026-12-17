/** Inline editor highlights: a thin underline and a faint tint per kind. */

import * as vscode from 'vscode';
import { TERM_KINDS, TermKind } from './engine';
import { Analysis, kindColorKey } from './treeView';

export class Highlights implements vscode.Disposable {
  private readonly types = new Map<TermKind, vscode.TextEditorDecorationType>();

  constructor() {
    for (const kind of TERM_KINDS) {
      const key = kindColorKey(kind);
      const underline = new vscode.ThemeColor(`scratee.${key}Underline`);
      this.types.set(
        kind,
        vscode.window.createTextEditorDecorationType({
          backgroundColor: new vscode.ThemeColor(`scratee.${key}Background`),
          borderColor: underline,
          borderStyle: 'solid',
          borderWidth: '0 0 1px 0',
          overviewRulerColor: underline,
          overviewRulerLane: vscode.OverviewRulerLane.Right,
          rangeBehavior: vscode.DecorationRangeBehavior.ClosedClosed,
        }),
      );
    }
  }

  /**
   * Decorates every visible editor showing the analysed document, and clears
   * all others (or all of them when `enabled` is false).
   */
  apply(analysis: Analysis | undefined, enabled: boolean): void {
    const byKind = new Map<TermKind, vscode.DecorationOptions[]>(TERM_KINDS.map((k) => [k, []]));
    if (analysis && enabled) {
      for (const entry of analysis.terms) {
        const hover = new vscode.MarkdownString();
        hover.appendMarkdown('**SCRATEE** · ');
        hover.appendText(entry.term);
        hover.appendMarkdown(` · \`${entry.kind}\` · score ${entry.score.toFixed(3)} · ×${entry.count}`);
        const list = byKind.get(entry.kind);
        for (const occurrence of entry.occurrences) {
          if (occurrence.exact) list?.push({ range: occurrence.range, hoverMessage: hover });
        }
      }
    }
    for (const editor of vscode.window.visibleTextEditors) {
      const show = enabled && analysis !== undefined && editor.document === analysis.document;
      for (const [kind, type] of this.types) {
        editor.setDecorations(type, show ? (byKind.get(kind) ?? []) : []);
      }
    }
  }

  dispose(): void {
    for (const type of this.types.values()) type.dispose();
    this.types.clear();
  }
}
