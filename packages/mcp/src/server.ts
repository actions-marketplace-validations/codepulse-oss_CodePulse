import fsSync from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CODEPULSE_MCP_TOOL_COUNT } from './schemas/tool-schemas.js';
import { createMcpToolContext, type McpGitHubOps, type McpServerDeps } from './tools/context.js';
import { registerScanTools } from './tools/scan.js';
import { registerAuditTools } from './tools/audit.js';
import { registerAutofixTools } from './tools/autofix.js';
import { registerPrTools } from './tools/pr.js';
import { registerIncidentTools } from './tools/incidents.js';
import { registerConstitutionTools } from './tools/constitution.js';
import { registerDiagnosticsTools } from './tools/diagnostics.js';
import { registerSecurityHarnessTools } from './tools/security-harness.js';
import { registerMcpResourcesAndPrompts } from './resources.js';

export { CODEPULSE_MCP_TOOL_COUNT };
export type { McpGitHubOps, McpServerDeps };

function readMcpPackageVersion(): string {
  try {
    const raw = fsSync.readFileSync(
      path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../package.json'),
      'utf8'
    );
    const parsed = JSON.parse(raw) as { version?: string };
    if (typeof parsed.version === 'string' && parsed.version.trim()) return parsed.version.trim();
  } catch {
    // Fallback cleanly when bundled
  }
  return '3.4.1';
}

const MCP_PACKAGE_VERSION = readMcpPackageVersion();

/**
 * Create the CodePulse Closed-Loop MCP Server exposing all modular tools,
 * resources, and prompts for AI coding agents.
 */
export function createCodePulseMcpServer(deps: McpServerDeps): McpServer {
  const server = new McpServer({
    name: 'codepulse',
    version: MCP_PACKAGE_VERSION
  });

  const ctx = createMcpToolContext(server, deps, MCP_PACKAGE_VERSION);
  registerScanTools(ctx);
  registerAuditTools(ctx);
  registerAutofixTools(ctx);
  registerPrTools(ctx);
  registerIncidentTools(ctx);
  registerConstitutionTools(ctx);
  registerDiagnosticsTools(ctx);
  registerSecurityHarnessTools(ctx);
  registerMcpResourcesAndPrompts(ctx);

  return server;
}

export async function startStdioMcpServer(deps: McpServerDeps): Promise<McpServer> {
  const server = createCodePulseMcpServer(deps);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}

/**
 * Handle Streamable HTTP / SSE MCP requests on `/mcp` for Docker/cloud/remote AI coding agents.
 * Uses stateless JSON/SSE responses per HTTP call so any remote MCP client can connect cleanly.
 */
export async function handleMcpHttpRequest(
  deps: McpServerDeps,
  req: IncomingMessage,
  res: ServerResponse,
  parsedBody?: unknown
): Promise<void> {
  const server = createCodePulseMcpServer(deps);
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true
  });
  res.on('close', () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, parsedBody);
}
