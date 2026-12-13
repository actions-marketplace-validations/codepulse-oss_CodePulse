import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import Parser from 'web-tree-sitter';
import { LRUCache } from 'lru-cache';

const require = createRequire(import.meta.url);

export interface LanguageMapping {
  lang: string;
  wasm: string;
}

export const EXT_TO_LANGUAGE: Record<string, LanguageMapping> = {
  // TypeScript & JavaScript
  '.ts': { lang: 'typescript', wasm: 'tree-sitter-typescript.wasm' },
  '.mts': { lang: 'typescript', wasm: 'tree-sitter-typescript.wasm' },
  '.cts': { lang: 'typescript', wasm: 'tree-sitter-typescript.wasm' },
  '.tsx': { lang: 'tsx', wasm: 'tree-sitter-tsx.wasm' },
  '.js': { lang: 'javascript', wasm: 'tree-sitter-javascript.wasm' },
  '.mjs': { lang: 'javascript', wasm: 'tree-sitter-javascript.wasm' },
  '.cjs': { lang: 'javascript', wasm: 'tree-sitter-javascript.wasm' },
  '.jsx': { lang: 'javascript', wasm: 'tree-sitter-javascript.wasm' },

  // Backend / Systems
  '.py': { lang: 'python', wasm: 'tree-sitter-python.wasm' },
  '.go': { lang: 'go', wasm: 'tree-sitter-go.wasm' },
  '.rs': { lang: 'rust', wasm: 'tree-sitter-rust.wasm' },
  '.java': { lang: 'java', wasm: 'tree-sitter-java.wasm' },
  '.cs': { lang: 'csharp', wasm: 'tree-sitter-c_sharp.wasm' },
  '.php': { lang: 'php', wasm: 'tree-sitter-php.wasm' },
  '.kt': { lang: 'kotlin', wasm: 'tree-sitter-kotlin.wasm' },
  '.kts': { lang: 'kotlin', wasm: 'tree-sitter-kotlin.wasm' },
  '.swift': { lang: 'swift', wasm: 'tree-sitter-swift.wasm' },
  '.dart': { lang: 'dart', wasm: 'tree-sitter-dart.wasm' },
  '.rb': { lang: 'ruby', wasm: 'tree-sitter-ruby.wasm' },
  '.c': { lang: 'c', wasm: 'tree-sitter-c.wasm' },
  '.h': { lang: 'c', wasm: 'tree-sitter-c.wasm' },
  '.cpp': { lang: 'cpp', wasm: 'tree-sitter-cpp.wasm' },
  '.cc': { lang: 'cpp', wasm: 'tree-sitter-cpp.wasm' },
  '.hpp': { lang: 'cpp', wasm: 'tree-sitter-cpp.wasm' },
  '.cxx': { lang: 'cpp', wasm: 'tree-sitter-cpp.wasm' },
  '.m': { lang: 'objc', wasm: 'tree-sitter-objc.wasm' },
  '.mm': { lang: 'objc', wasm: 'tree-sitter-objc.wasm' },
  '.zig': { lang: 'zig', wasm: 'tree-sitter-zig.wasm' },

  // Functional / JVM / Web3 / Verification
  '.scala': { lang: 'scala', wasm: 'tree-sitter-scala.wasm' },
  '.ex': { lang: 'elixir', wasm: 'tree-sitter-elixir.wasm' },
  '.exs': { lang: 'elixir', wasm: 'tree-sitter-elixir.wasm' },
  '.elm': { lang: 'elm', wasm: 'tree-sitter-elm.wasm' },
  '.ml': { lang: 'ocaml', wasm: 'tree-sitter-ocaml.wasm' },
  '.mli': { lang: 'ocaml', wasm: 'tree-sitter-ocaml.wasm' },
  '.lua': { lang: 'lua', wasm: 'tree-sitter-lua.wasm' },
  '.el': { lang: 'elisp', wasm: 'tree-sitter-elisp.wasm' },
  '.res': { lang: 'rescript', wasm: 'tree-sitter-rescript.wasm' },
  '.resi': { lang: 'rescript', wasm: 'tree-sitter-rescript.wasm' },
  '.sol': { lang: 'solidity', wasm: 'tree-sitter-solidity.wasm' },
  '.ql': { lang: 'ql', wasm: 'tree-sitter-ql.wasm' },
  '.qll': { lang: 'ql', wasm: 'tree-sitter-ql.wasm' },
  '.tla': { lang: 'tlaplus', wasm: 'tree-sitter-tlaplus.wasm' },
  '.rdl': { lang: 'systemrdl', wasm: 'tree-sitter-systemrdl.wasm' },

  // Web / Templates / Config / Shell
  '.vue': { lang: 'vue', wasm: 'tree-sitter-vue.wasm' },
  '.svelte': { lang: 'svelte', wasm: 'tree-sitter-tsx.wasm' },
  '.astro': { lang: 'astro', wasm: 'tree-sitter-tsx.wasm' },
  '.erb': { lang: 'embedded_template', wasm: 'tree-sitter-embedded_template.wasm' },
  '.ejs': { lang: 'embedded_template', wasm: 'tree-sitter-embedded_template.wasm' },
  '.yaml': { lang: 'yaml', wasm: 'tree-sitter-yaml.wasm' },
  '.yml': { lang: 'yaml', wasm: 'tree-sitter-yaml.wasm' },
  '.sh': { lang: 'bash', wasm: 'tree-sitter-bash.wasm' },
  '.bash': { lang: 'bash', wasm: 'tree-sitter-bash.wasm' },
  '.html': { lang: 'html', wasm: 'tree-sitter-html.wasm' },
  '.htm': { lang: 'html', wasm: 'tree-sitter-html.wasm' },
  '.css': { lang: 'css', wasm: 'tree-sitter-css.wasm' },
  '.scss': { lang: 'css', wasm: 'tree-sitter-css.wasm' },
  '.json': { lang: 'json', wasm: 'tree-sitter-json.wasm' },
  '.toml': { lang: 'toml', wasm: 'tree-sitter-toml.wasm' },

  // SQL handled cleanly by extractSqlTables without attempting missing tree-sitter-sql.wasm
  '.sql': { lang: 'sql', wasm: '' }
};

export const KNOWN_INCOMPAT_WASMS = new Set([
  'tree-sitter-dart.wasm',
  'tree-sitter-elm.wasm',
  'tree-sitter-ocaml.wasm',
  'tree-sitter-ql.wasm',
  'tree-sitter-swift.wasm',
  'tree-sitter-yaml.wasm'
]);

export const MAX_CACHED_LANGUAGES = 14;

export class WasmParserPool {
  private static initialized = false;
  private static initPromise: Promise<void> | null = null;
  private static languageCache = new LRUCache<string, Parser.Language>({ max: 6 });
  private static languagePromises = new Map<string, Promise<Parser.Language | null>>();
  private static failedWasms = new Set<string>();

  static resolveWasmDir(): string | null {
    if (process.env.CODEPULSE_WASM_DIR) {
      return process.env.CODEPULSE_WASM_DIR;
    }
    try {
      const pkgJsonPath = require.resolve('tree-sitter-wasms/package.json');
      return path.join(path.dirname(pkgJsonPath), 'out');
    } catch {
      return null;
    }
  }

  static async ensureInit(): Promise<void> {
    if (WasmParserPool.initialized) return;
    if (!WasmParserPool.initPromise) {
      WasmParserPool.initPromise = (async () => {
        const wasmDir = WasmParserPool.resolveWasmDir();
        if (wasmDir && process.env.CODEPULSE_WASM_DIR) {
          await Parser.init({
            locateFile: (scriptName: string) => path.join(wasmDir, scriptName)
          });
        } else {
          await Parser.init();
        }
        WasmParserPool.initialized = true;
      })().catch((err) => {
        WasmParserPool.initPromise = null;
        throw err;
      });
    }
    return WasmParserPool.initPromise;
  }

  static async loadLanguageForExt(ext: string): Promise<{ lang: string; language: Parser.Language } | null> {
    const meta = EXT_TO_LANGUAGE[ext.toLowerCase()];
    if (!meta || !meta.wasm) return null;
    await WasmParserPool.ensureInit();
    const language = await WasmParserPool.loadLanguage(meta.wasm);
    if (!language) return null;
    return { lang: meta.lang, language };
  }

  static async loadLanguage(wasmName: string): Promise<Parser.Language | null> {
    if (WasmParserPool.failedWasms.has(wasmName)) return null;
    if (KNOWN_INCOMPAT_WASMS.has(wasmName) && process.env.CODEPULSE_STRICT_ALL_WASM !== '1') {
      return null;
    }

    const cached = WasmParserPool.languageCache.get(wasmName);
    if (cached) return cached;

    const inFlight = WasmParserPool.languagePromises.get(wasmName);
    if (inFlight) return inFlight;

    const wasmDir = WasmParserPool.resolveWasmDir();
    if (!wasmDir) return null;
    const wasmPath = path.join(wasmDir, wasmName);
    const loadPromise = (async (): Promise<Parser.Language | null> => {
      try {
        await fs.access(wasmPath);
        const lang = await Parser.Language.load(wasmPath);
        WasmParserPool.languageCache.set(wasmName, lang);
        return lang;
      } catch {
        WasmParserPool.failedWasms.add(wasmName);
        return null;
      } finally {
        WasmParserPool.languagePromises.delete(wasmName);
      }
    })();
    WasmParserPool.languagePromises.set(wasmName, loadPromise);
    return loadPromise;
  }
}
