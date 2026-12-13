import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  CodeAction,
  CodeActionKind,
  CodeLens,
  Diagnostic,
  DiagnosticSeverity,
  ProposedFeatures,
  Range,
  TextDocumentSyncKind,
  TextDocuments,
  TextEdit,
  createConnection,
  type Connection,
  type InitializeResult
} from 'vscode-languageserver/node';
import { TextDocument } from 'vscode-languageserver-textdocument';

let coreLspModPromise: Promise<typeof import('@codepulse-oss/core')> | null = null;
function loadCoreForLsp(): Promise<typeof import('@codepulse-oss/core')> {
  if (!coreLspModPromise) {
    coreLspModPromise = import('@codepulse-oss/core');
  }
  return coreLspModPromise;
}

export interface LspServerHandle {
  connection: Connection;
  documents: TextDocuments<TextDocument>;
  validateTextDocument: (doc: TextDocument) => Promise<Diagnostic[]>;
}

function mapLspSeverity(sev: string): DiagnosticSeverity {
  if (sev === 'critical' || sev === 'high') return DiagnosticSeverity.Error;
  if (sev === 'medium') return DiagnosticSeverity.Warning;
  return DiagnosticSeverity.Information;
}

function uriToFsPath(uri: string): string | null {
  try {
    if (uri.startsWith('file://')) {
      return fileURLToPath(uri);
    }
    return path.resolve(uri);
  } catch {
    return null;
  }
}

export async function collectLspDiagnosticsForText(options: {
  uri: string;
  text: string;
  workspaceRoot?: string;
}): Promise<Diagnostic[]> {
  const fsPath = uriToFsPath(options.uri);
  const relFile =
    fsPath && options.workspaceRoot
      ? path.relative(options.workspaceRoot, fsPath).replace(/\\/g, '/')
      : fsPath
        ? path.basename(fsPath)
        : 'untitled.ts';
  const lines = options.text.split(/\r?\n/);
  const diagnostics: Diagnostic[] = [];
  const { evaluateConstitutionRules, runBuiltinSastOnContent, scanSecretsWithRegistry } = await loadCoreForLsp();

  const secrets = scanSecretsWithRegistry(relFile, options.text);
  for (const s of secrets) {
    const lineIdx = Math.max(0, Math.min(lines.length - 1, (s.lineStart || 1) - 1));
    const lineLen = Math.max(1, (lines[lineIdx] ?? '').length);
    diagnostics.push({
      severity: DiagnosticSeverity.Error,
      range: Range.create(lineIdx, 0, lineIdx, lineLen),
      message: `[${s.severity.toUpperCase()}] ${s.message}`,
      source: 'CodePulse',
      code: s.ruleId,
      data: { kind: 'secret', ruleId: s.ruleId, suggestion: 'Move secret into an environment variable or secret vault.' }
    });
  }

  const sast = runBuiltinSastOnContent(relFile, options.text);
  for (const d of sast) {
    const startIdx = Math.max(0, Math.min(lines.length - 1, (d.lineStart || 1) - 1));
    const endIdx = Math.max(startIdx, Math.min(lines.length - 1, (d.lineEnd || d.lineStart || 1) - 1));
    const endLen = Math.max(1, (lines[endIdx] ?? '').length);
    diagnostics.push({
      severity: mapLspSeverity(d.severity),
      range: Range.create(startIdx, 0, endIdx, endLen),
      message: `[${d.severity.toUpperCase()}] ${d.message}${d.suggestion ? ` — ${d.suggestion}` : ''}`,
      source: 'CodePulse',
      code: d.ruleId,
      data: { kind: 'sast', ruleId: d.ruleId, category: d.category, suggestion: d.suggestion }
    });
  }

  if (options.workspaceRoot && !relFile.startsWith('..')) {
    try {
      const constRes = await evaluateConstitutionRules({
        repoPath: options.workspaceRoot,
        files: [relFile],
        contentByFile: new Map([[relFile, options.text]])
      });
      for (const f of constRes.findings) {
        const lineIdx = Math.max(0, Math.min(lines.length - 1, (f.line_start || 1) - 1));
        const lineLen = Math.max(1, (lines[lineIdx] ?? '').length);
        diagnostics.push({
          severity: mapLspSeverity(f.severity),
          range: Range.create(lineIdx, 0, lineIdx, lineLen),
          message: `[CONSTITUTION] ${f.title} — ${f.recommendation}`,
          source: 'CodePulse',
          code: f.rule_id || 'CP-CONST-001',
          data: { kind: 'constitution', ruleId: f.rule_id, suggestion: f.recommendation }
        });
      }
    } catch {
      // Optional workspace constitution file
    }
  }

  return diagnostics;
}

export function buildCodeActionsForDiagnostics(doc: TextDocument, diags: Diagnostic[]): CodeAction[] {
  const actions: CodeAction[] = [];
  for (const d of diags) {
    if (d.source !== 'CodePulse') continue;
    const ruleCode = String(d.code ?? 'CP-RULE');
    const lineText = doc.getText(Range.create(d.range.start.line, 0, d.range.end.line, 4096));

    if (/http:\/\//i.test(lineText) && !/localhost|127\.0\.0\.1/.test(lineText)) {
      const fixed = lineText.replace(/http:\/\//gi, 'https://');
      actions.push({
        title: `CodePulse Quick Fix: Upgrade insecure http:// to https:// (${ruleCode})`,
        kind: CodeActionKind.QuickFix,
        diagnostics: [d],
        isPreferred: true,
        edit: {
          changes: {
            [doc.uri]: [TextEdit.replace(Range.create(d.range.start.line, 0, d.range.end.line, lineText.length), fixed)]
          }
        }
      });
    } else if (/SECRET|KEY|TOKEN|PASSWORD/i.test(ruleCode) || (d.data as { kind?: string } | undefined)?.kind === 'secret') {
      const sanitizedLine = lineText.replace(/(['"`])[^'"`\r\n]{8,}\1/, 'process.env.CODEPULSE_SECRET ?? ""');
      if (sanitizedLine !== lineText) {
        actions.push({
          title: `CodePulse Quick Fix: Externalize hardcoded secret to environment variable (${ruleCode})`,
          kind: CodeActionKind.QuickFix,
          diagnostics: [d],
          isPreferred: true,
          edit: {
            changes: {
              [doc.uri]: [TextEdit.replace(Range.create(d.range.start.line, 0, d.range.end.line, lineText.length), sanitizedLine)]
            }
          }
        });
      }
    } else if (/SQL/i.test(ruleCode)) {
      actions.push({
        title: `CodePulse Quick Fix: Mark SQL query for parameterized binding review (${ruleCode})`,
        kind: CodeActionKind.QuickFix,
        diagnostics: [d],
        edit: {
          changes: {
            [doc.uri]: [
              TextEdit.insert(
                Range.create(d.range.start.line, 0, d.range.start.line, 0).start,
                `// TODO(security): Convert template SQL into parameterized query ($1 / ?)\n`
              )
            ]
          }
        }
      });
    }

    actions.push({
      title: `CodePulse: Run Uncommitted Security & Graph Review (${ruleCode})`,
      kind: CodeActionKind.QuickFix,
      diagnostics: [d],
      command: {
        title: 'Run CodePulse Review on Uncommitted Changes',
        command: 'codepulse.reviewUncommittedChanges',
        arguments: [doc.uri]
      }
    });
  }
  return actions;
}

export function buildCodeLensesForDocument(doc: TextDocument): CodeLens[] {
  const lenses: CodeLens[] = [];
  const lines = doc.getText().split(/\r?\n/);
  for (let i = 0; i < lines.length && lenses.length < 25; i++) {
    const line = lines[i]!;
    const fnMatch = line.match(/^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/);
    if (fnMatch) {
      lenses.push({
        range: Range.create(i, 0, i, line.length),
        command: {
          title: `$(shield) CodePulse: Inspect Blast Radius (${fnMatch[1]})`,
          command: 'codepulse.inspectBlastRadius',
          arguments: [doc.uri, fnMatch[1]]
        }
      });
    }
  }
  return lenses;
}

export function startCodePulseLspServer(options: { defaultWorkspaceRoot?: string } = {}): LspServerHandle {
  const connection = createConnection(ProposedFeatures.all, process.stdin, process.stdout);
  const documents = new TextDocuments(TextDocument);
  let workspaceRoot = options.defaultWorkspaceRoot ? path.resolve(options.defaultWorkspaceRoot) : process.cwd();
  const diagCache = new Map<string, Diagnostic[]>();

  connection.onInitialize((params): InitializeResult => {
    const firstFolder = params.workspaceFolders?.[0]?.uri ?? params.rootUri;
    if (firstFolder) {
      const resolved = uriToFsPath(firstFolder);
      if (resolved) workspaceRoot = resolved;
    } else if (params.rootPath) {
      workspaceRoot = path.resolve(params.rootPath);
    }

    // Warm up @codepulse-oss/core asynchronously after returning initialize immediately
    void loadCoreForLsp().catch(() => undefined);

    return {
      capabilities: {
        textDocumentSync: TextDocumentSyncKind.Incremental,
        codeActionProvider: {
          codeActionKinds: [CodeActionKind.QuickFix, CodeActionKind.SourceFixAll]
        },
        codeLensProvider: {
          resolveProvider: false
        },
        executeCommandProvider: {
          commands: ['codepulse.reviewUncommittedChanges']
        }
      },
      serverInfo: {
        name: 'codepulse-lsp'
      }
    };
  });

  const validateTextDocument = async (doc: TextDocument): Promise<Diagnostic[]> => {
    const diags = await collectLspDiagnosticsForText({
      uri: doc.uri,
      text: doc.getText(),
      workspaceRoot
    });
    diagCache.set(doc.uri, diags);
    void connection.sendDiagnostics({ uri: doc.uri, diagnostics: diags });
    return diags;
  };

  documents.onDidOpen((ev) => {
    void validateTextDocument(ev.document);
  });
  documents.onDidChangeContent((ev) => {
    void validateTextDocument(ev.document);
  });
  documents.onDidSave((ev) => {
    void validateTextDocument(ev.document);
  });
  documents.onDidClose((ev) => {
    diagCache.delete(ev.document.uri);
    void connection.sendDiagnostics({ uri: ev.document.uri, diagnostics: [] });
  });

  connection.onCodeAction((params) => {
    const doc = documents.get(params.textDocument.uri);
    if (!doc) return [];
    const contextDiags =
      params.context.diagnostics.length > 0
        ? params.context.diagnostics
        : (diagCache.get(params.textDocument.uri) ?? []).filter(
            (d) =>
              d.range.end.line >= params.range.start.line &&
              d.range.start.line <= params.range.end.line
          );
    return buildCodeActionsForDiagnostics(doc, contextDiags);
  });

  connection.onCodeLens((params) => {
    const doc = documents.get(params.textDocument.uri);
    if (!doc) return [];
    return buildCodeLensesForDocument(doc);
  });

  connection.onExecuteCommand(async (params) => {
    if (params.command !== 'codepulse.reviewUncommittedChanges') {
      return { ok: false, error: `Unknown command ${params.command}` };
    }
    const { CodePulseDatabase, CodePulseReviewEngine } = await import('@codepulse-oss/core');
    const dbPath = process.env.CODEPULSE_DB_PATH ?? path.join(workspaceRoot, '.codepulse', 'codepulse.db');
    await fs.mkdir(path.dirname(dbPath), { recursive: true });
    const db = new CodePulseDatabase(dbPath);
    try {
      const repo = db.upsertRepo({ name: path.basename(workspaceRoot), localPath: workspaceRoot });
      const engine = new CodePulseReviewEngine(db);
      const output = await engine.runReview({
        repoId: repo.id,
        repoPath: workspaceRoot,
        target: 'local_uncommitted',
        mode: 'fast',
        enableExternalSast: false
      });

      const grouped = new Map<string, Diagnostic[]>();
      for (const f of output.findings) {
        const absFile = path.resolve(workspaceRoot, f.file);
        const fileUri = pathToFileURL(absFile).href;
        const arr = grouped.get(fileUri) ?? [];
        arr.push({
          severity: mapLspSeverity(f.severity),
          range: Range.create(Math.max(0, f.line_start - 1), 0, Math.max(0, (f.line_end || f.line_start) - 1), 200),
          message: `[${f.severity.toUpperCase()}] ${f.title} — ${f.recommendation}`,
          source: 'CodePulse',
          code: f.rule_id ?? f.id
        });
        grouped.set(fileUri, arr);
      }
      for (const [uri, list] of grouped.entries()) {
        diagCache.set(uri, list);
        void connection.sendDiagnostics({ uri, diagnostics: list });
      }
      return {
        ok: true,
        passed: output.merge_gate.passed,
        findingsCount: output.findings.length,
        summary: output.summary
      };
    } finally {
      db.close();
    }
  });

  documents.listen(connection);
  connection.listen();
  return { connection, documents, validateTextDocument };
}
