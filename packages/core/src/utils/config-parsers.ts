import YAML from 'yaml';
import { parse as parseJsonc, printParseErrorCode, type ParseError } from 'jsonc-parser';
import { parse as parseToml } from 'smol-toml';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import plist from 'plist';
import * as bplistParser from 'bplist-parser';
import ignore from 'ignore';
import picomatch from 'picomatch';
import { defu } from 'defu';
import pathe from 'pathe';
import stripAnsi from 'strip-ansi';

export { pathe, stripAnsi, defu };

export function parseYamlConfig<T = unknown>(raw: string): T {
  return YAML.parse(raw) as T;
}

export function parseJsoncConfig<T = unknown>(raw: string): {
  data: T | undefined;
  errors: Array<{ code: string; offset: number; length: number }>;
} {
  const parseErrors: ParseError[] = [];
  const data = parseJsonc(raw, parseErrors, {
    allowTrailingComma: true,
    disallowComments: false
  }) as T | undefined;
  return {
    data,
    errors: parseErrors.map((e) => ({
      code: printParseErrorCode(e.error),
      offset: e.offset,
      length: e.length
    }))
  };
}

export function parseTomlConfig<T = Record<string, unknown>>(raw: string): T {
  return parseToml(raw) as T;
}

export function parseXmlSafe<T = Record<string, unknown>>(raw: string): {
  valid: boolean;
  hasEntityDecl: boolean;
  data?: T;
  error?: string;
} {
  const hasEntityDecl = /<!(?:DOCTYPE|ENTITY)\b[^>]*>/i.test(raw);
  const validation = XMLValidator.validate(raw, { allowBooleanAttributes: true });
  if (validation !== true) {
    return {
      valid: false,
      hasEntityDecl,
      error: validation.err?.msg || 'Invalid XML structure'
    };
  }
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    processEntities: false,
    allowBooleanAttributes: true
  });
  return {
    valid: true,
    hasEntityDecl,
    data: parser.parse(raw) as T
  };
}

export function parsePlistAuto(raw: Buffer | string): Record<string, unknown> | null {
  try {
    if (Buffer.isBuffer(raw)) {
      if (raw.subarray(0, 6).toString('ascii') === 'bplist') {
        const parsed = bplistParser.parseBuffer(raw);
        return (Array.isArray(parsed) ? parsed[0] : parsed) as Record<string, unknown>;
      }
      return plist.parse(raw.toString('utf8')) as Record<string, unknown>;
    }
    if (raw.startsWith('bplist')) {
      const parsed = bplistParser.parseBuffer(Buffer.from(raw, 'latin1'));
      return (Array.isArray(parsed) ? parsed[0] : parsed) as Record<string, unknown>;
    }
    return plist.parse(raw) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function mergeConfigsDeep<T extends Record<string, unknown>>(
  override: Partial<T>,
  defaults: T
): T {
  return defu(override as Record<string, unknown>, defaults as Record<string, unknown>) as T;
}

export function createGitIgnoreMatcher(patterns: string[]) {
  const ig = ignore();
  ig.add(patterns);
  return ig;
}

export function createGlobMatcher(patterns: string | string[], nocase = false): (target: string) => boolean {
  return picomatch(patterns, { dot: true, nocase });
}
