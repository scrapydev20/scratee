/**
 * SCRATEE for VS Code: local, deterministic term extraction with `scratee-wasm`.
 *
 * Nothing leaves the machine: extraction runs in-process in WebAssembly, and
 * nothing about documents or terms is logged.
 */

import { performance } from 'node:perf_hooks';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  ExtractedTerm,
  ExtractionResult,
  LogExtractionResult,
  LogTerm,
  Occurrence,
  compactJson,
  estimateTokens,
  extractLog,
  extractText,
  logOccurrences,
  normalizeLog,
  textOccurrences,
} from './engine';
import { Highlights } from './highlights';
import { TRIAGE_SCHEME, TriageDocuments, renderTriage } from './triage';
import { Analysis, Mode, TermEntry, TermTreeProvider } from './treeView';
import { utf8ByteLength } from './utf8';

const TEXT_EXTENSIONS = new Set(['.md', '.mdx', '.txt']);
const LOG_EXTENSIONS = new Set(['.log']);
const DEBOUNCE_MS = 300;
/** Schemes that are never extracted automatically (panels, our own output). */
const IGNORED_SCHEMES = new Set(['output', 'debug', 'vscode-settings', TRIAGE_SCHEME]);
const IDLE_MESSAGE = 'Open a .md, .mdx, .txt or .log file to see its technical terms.';

/** Mode for a supported file, or `undefined` for other files. */
function modeFor(document: vscode.TextDocument): Mode | undefined {
  if (IGNORED_SCHEMES.has(document.uri.scheme)) return undefined;
  const ext = path.extname(document.uri.path).toLowerCase();
  if (LOG_EXTENSIONS.has(ext)) return 'log';
  if (TEXT_EXTENSIONS.has(ext)) return 'text';
  if (document.isUntitled) {
    if (document.languageId === 'log') return 'log';
    if (['markdown', 'mdx', 'plaintext'].includes(document.languageId)) return 'text';
  }
  return undefined;
}

/** Mode for an explicit command on any file: `.log` or log language → log. */
function forcedModeFor(document: vscode.TextDocument): Mode {
  return modeFor(document) ?? (document.languageId === 'log' ? 'log' : 'text');
}

function config() {
  const c = vscode.workspace.getConfiguration('scratee');
  return {
    topK: Math.max(1, Math.floor(c.get<number>('topK', 100))),
    highlights: c.get<boolean>('highlights.enabled', true),
    maxBytes: Math.max(0.1, c.get<number>('maxFileSizeMB', 5)) * 1024 * 1024,
  };
}

/** Extracts terms from `document` and maps every occurrence to a range. */
function analyze(document: vscode.TextDocument, mode: Mode, topK: number): Analysis {
  const text = document.getText();
  const started = performance.now();
  let result: ExtractionResult | LogExtractionResult;
  let occurrences: Occurrence[][];
  if (mode === 'log') {
    const log = extractLog(text, topK, false);
    result = log;
    occurrences = logOccurrences(text, log.terms);
  } else {
    result = extractText(text, topK);
    occurrences = textOccurrences(text, result.terms);
  }
  const elapsedMs = performance.now() - started;

  const terms: TermEntry[] = result.terms.map((t: ExtractedTerm | LogTerm, i) => ({
    term: t.term,
    normalized: t.normalized,
    kind: t.kind,
    score: t.score,
    count: t.count,
    lines: 'lines' in t ? t.lines : undefined,
    occurrences: (occurrences[i] ?? []).map((o) => ({
      range: new vscode.Range(document.positionAt(o.start), document.positionAt(o.end)),
      exact: o.exact,
    })),
  }));
  return { document, version: document.version, mode, result, terms, elapsedMs };
}

export function activate(context: vscode.ExtensionContext): void {
  const provider = new TermTreeProvider();
  const treeView = vscode.window.createTreeView('scratee.terms', {
    treeDataProvider: provider,
    showCollapseAll: true,
  });
  const highlights = new Highlights();
  const triage = new TriageDocuments();

  let analysis: Analysis | undefined;
  let timer: NodeJS.Timeout | undefined;

  const show = (next: Analysis | undefined, message?: string): void => {
    analysis = next;
    provider.setAnalysis(next);
    highlights.apply(next, config().highlights);
    if (next) {
      const name = path.basename(next.document.uri.path) || next.document.uri.toString();
      treeView.description = `${name} · ${next.mode === 'log' ? 'log' : 'text'}`;
      treeView.message = message ?? summary(next);
    } else {
      treeView.description = undefined;
      treeView.message = message ?? IDLE_MESSAGE;
    }
  };

  /** Extracts `document` unless the current analysis is already up to date. */
  const refresh = (document: vscode.TextDocument, mode: Mode, opts: { force?: boolean; notify?: boolean } = {}): boolean => {
    if (timer) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (!opts.force && analysis?.document === document && analysis.version === document.version && analysis.mode === mode) {
      return true;
    }
    const { topK, maxBytes } = config();
    const bytes = utf8ByteLength(document.getText());
    if (bytes > maxBytes) {
      const msg = `File is ${(bytes / 1048576).toFixed(1)} MB, over scratee.maxFileSizeMB (${(maxBytes / 1048576).toFixed(1)} MB).`;
      show(undefined, msg);
      if (opts.notify) void vscode.window.showWarningMessage(`SCRATEE: ${msg}`);
      return false;
    }
    try {
      show(analyze(document, mode, topK));
      return true;
    } catch (err) {
      const msg = `Extraction failed: ${errorMessage(err)}`;
      show(undefined, msg);
      if (opts.notify) void vscode.window.showErrorMessage(`SCRATEE: ${msg}`);
      return false;
    }
  };

  /** Follows the active editor: extracts supported files, clears otherwise. */
  const followActiveEditor = (editor: vscode.TextEditor | undefined): void => {
    // Focus moved to a panel or webview: keep the last results.
    if (!editor || IGNORED_SCHEMES.has(editor.document.uri.scheme)) return;
    const mode = modeFor(editor.document);
    if (mode) {
      refresh(editor.document, mode);
    } else if (analysis?.document !== editor.document) {
      show(undefined);
    }
  };

  /** The active editor's document, or a warning when there is none. */
  const activeDocument = (): vscode.TextDocument | undefined => {
    const document = vscode.window.activeTextEditor?.document;
    if (!document) void vscode.window.showWarningMessage('SCRATEE: open a file in the editor first.');
    return document;
  };

  context.subscriptions.push(
    treeView,
    highlights,
    triage,
    vscode.workspace.registerTextDocumentContentProvider(TRIAGE_SCHEME, triage),

    vscode.window.onDidChangeActiveTextEditor(followActiveEditor),
    vscode.window.onDidChangeVisibleTextEditors(() => highlights.apply(analysis, config().highlights)),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (e.contentChanges.length === 0) return;
      const document = e.document;
      const tracked = analysis?.document === document;
      const active = vscode.window.activeTextEditor?.document === document;
      const mode = tracked ? analysis?.mode : active ? modeFor(document) : undefined;
      if (!mode) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = undefined;
        refresh(document, mode);
      }, DEBOUNCE_MS);
    }),
    vscode.workspace.onDidCloseTextDocument((document) => {
      if (document.uri.scheme === TRIAGE_SCHEME) triage.forget(document.uri);
      if (analysis?.document === document) show(undefined);
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('scratee.topK') || e.affectsConfiguration('scratee.maxFileSizeMB')) {
        if (analysis) refresh(analysis.document, analysis.mode, { force: true });
        else followActiveEditor(vscode.window.activeTextEditor);
      } else if (e.affectsConfiguration('scratee.highlights.enabled')) {
        highlights.apply(analysis, config().highlights);
      }
    }),

    vscode.commands.registerCommand('scratee.extract', () => {
      const document = activeDocument();
      if (!document) return;
      if (refresh(document, forcedModeFor(document), { force: true, notify: true }) && analysis) {
        vscode.window.setStatusBarMessage(`SCRATEE: ${summary(analysis)}`, 4000);
      }
    }),

    vscode.commands.registerCommand('scratee.toggleHighlights', async () => {
      const enabled = !config().highlights;
      await vscode.workspace
        .getConfiguration('scratee')
        .update('highlights.enabled', enabled, vscode.ConfigurationTarget.Global);
      highlights.apply(analysis, enabled);
      vscode.window.setStatusBarMessage(`SCRATEE: highlights ${enabled ? 'on' : 'off'}`, 2500);
    }),

    vscode.commands.registerCommand('scratee.reveal', async (uri: vscode.Uri, range: vscode.Range) => {
      const document = await vscode.workspace.openTextDocument(uri);
      const selection = document.validateRange(range);
      const editor = await vscode.window.showTextDocument(document, { selection, preview: false });
      editor.revealRange(selection, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
    }),

    vscode.commands.registerCommand('scratee.triageLog', async () => {
      const document = activeDocument();
      if (!document) return;
      const text = document.getText();
      if (utf8ByteLength(text) > config().maxBytes * 4) {
        void vscode.window.showWarningMessage('SCRATEE: this file is too large to triage in the editor.');
        return;
      }
      try {
        const started = performance.now();
        const result = extractLog(text, config().topK, true);
        const normalized = normalizeLog(text, true);
        const content = renderTriage(document.uri, result, normalized, performance.now() - started);
        const uri = triage.set(document.uri, content);
        const doc = await vscode.workspace.openTextDocument(uri);
        await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.Beside, preview: false });
      } catch (err) {
        void vscode.window.showErrorMessage(`SCRATEE: triage failed: ${errorMessage(err)}`);
      }
    }),

    vscode.commands.registerCommand('scratee.copyCompactJson', async () => {
      const document = activeDocument();
      if (!document) return;
      const mode = analysis?.document === document ? analysis.mode : forcedModeFor(document);
      if (!refresh(document, mode, { notify: true }) || !analysis) return;
      const json = compactJson(analysis.result);
      await vscode.env.clipboard.writeText(json);
      const jsonTokens = estimateTokens(json);
      const fileTokens = estimateTokens(document.getText());
      const saved = fileTokens > 0 ? Math.round((1 - jsonTokens / fileTokens) * 100) : 0;
      const comparison =
        saved > 0
          ? `~${jsonTokens.toLocaleString('en-US')} tokens vs ~${fileTokens.toLocaleString('en-US')} for the file (~${saved}% fewer)`
          : `~${jsonTokens.toLocaleString('en-US')} tokens; the file itself is only ~${fileTokens.toLocaleString('en-US')}`;
      void vscode.window.showInformationMessage(
        `SCRATEE: copied ${analysis.terms.length} terms as compact JSON. ${comparison}, estimated at 4 chars/token.`,
      );
    }),
  );

  followActiveEditor(vscode.window.activeTextEditor);
  if (!analysis) show(undefined);
}

export function deactivate(): void {
  // Disposables are released through context.subscriptions.
}

function summary(a: Analysis): string {
  const terms = `${a.terms.length} term${a.terms.length === 1 ? '' : 's'}`;
  if (a.mode === 'log' && 'total_lines' in a.result) {
    return `${terms} · ${a.result.total_lines.toLocaleString('en-US')} log lines · ${a.elapsedMs.toFixed(1)} ms`;
  }
  return `${terms} · ${a.elapsedMs.toFixed(1)} ms`;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
