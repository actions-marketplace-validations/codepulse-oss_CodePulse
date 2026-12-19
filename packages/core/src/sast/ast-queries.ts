import path from 'node:path';
import Parser from 'web-tree-sitter';
import { TreeSitterGraphIndexer } from '../graph/tree-sitter-indexer.js';
import type { FindingCategory, FindingSeverity, NormalizedDiagnostic } from '../types/review.js';
import { maskSecrets } from '../utils/platform.js';

interface ScmRule {
  id: string;
  severity: FindingSeverity;
  category: FindingCategory;
  cwe?: string;
  query: string;
  captureName: string;
  predicate?: (match: Parser.QueryMatch, node: Parser.SyntaxNode, file: string, content: string) => boolean;
  message: string;
  suggestion: string;
}

function captureNode(match: Parser.QueryMatch, name: string): Parser.SyntaxNode | undefined {
  return match.captures.find((c) => c.name === name)?.node;
}

function isInsideAsyncFunction(node: Parser.SyntaxNode): boolean {
  let cur: Parser.SyntaxNode | null = node.parent;
  while (cur) {
    if (
      cur.type === 'function_declaration' ||
      cur.type === 'function_expression' ||
      cur.type === 'arrow_function' ||
      cur.type === 'method_definition'
    ) {
      return /^\s*(?:export\s+)?async\b/.test(cur.text) || cur.children.some((c) => c.type === 'async');
    }
    cur = cur.parent;
  }
  return false;
}

function hasAwaitOrThenParent(node: Parser.SyntaxNode): boolean {
  let cur: Parser.SyntaxNode | null = node.parent;
  while (cur && cur.type !== 'statement_block' && cur.type !== 'program') {
    if (cur.type === 'await_expression' || cur.type === 'return_statement' || cur.type === 'variable_declarator') {
      return true;
    }
    if (cur.type === 'member_expression' && /\.(?:then|catch|finally)$/.test(cur.text)) {
      return true;
    }
    cur = cur.parent;
  }
  return false;
}

const JS_TS_RULES: ScmRule[] = [
  {
    id: 'CP-AST-SQLI-TEMPLATE',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (call_expression
        function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
        arguments: (arguments (template_string (template_substitution)) @arg)
        (#match? @fn "^(query|queryRaw|execute|raw|unsafe|prepare|exec)$")
      ) @call
    `,
    predicate: (_m, node) => {
      const fnText = node.childForFieldName('function')?.text ?? '';
      // Skip RegExp.prototype.exec() — never a SQL database call
      if (/\.exec$/.test(fnText) && /\/[gimsuy]*\.exec$/.test(fnText)) return false;
      const arg = node.childForFieldName('arguments')?.text ?? '';
      if (!/SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|GRANT|ALTER|\$\{/i.test(arg)) return false;
      // Only treat `exec()` as SQL when SQL keywords appear inside the template string
      if (/\.exec$/.test(fnText) && !/\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|GRANT|ALTER|CREATE\s+TABLE)\b/i.test(arg)) return false;
      // Ignore template literals whose ONLY interpolations are UPPER_SNAKE_CASE numeric/config constants
      const slots = Array.from(arg.matchAll(/\$\{([^}]+)\}/g)).map((x) => (x[1] ?? '').trim());
      if (slots.length > 0 && slots.every((s) => /^[A-Z][A-Z0-9_]*$/.test(s))) return false;
      // Ignore sanitized quoted SQL identifiers (e.g. migration-replay RLS probe on `tblIdent`)
      if (slots.length > 0 && slots.every((s) => /^(?:tblIdent|insertCols|insertVals)$/.test(s))) return false;
      return true;
    },
    message: 'SQL query string built via template interpolation inside database call (SQL injection risk).',
    suggestion: 'Use parameterized placeholders ($1, ?) or typed query builder bindings instead of ${...}.'
  },
  {
    id: 'CP-AST-SQLI-CONCAT',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (call_expression
        function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
        arguments: (arguments (binary_expression) @arg)
        (#match? @fn "^(query|queryRaw|execute|raw|prepare|exec)$")
      ) @call
    `,
    predicate: (m) => {
      const argText = captureNode(m, 'arg')?.text ?? '';
      return /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(argText);
    },
    message: 'SQL query constructed using binary string concatenation (`+`).',
    suggestion: 'Bind user values cleanly as query parameters rather than concatenating strings.'
  },
  {
    id: 'CP-AST-XSS-INNERHTML',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-79',
    captureName: 'assign',
    query: `
      (assignment_expression
        left: (member_expression property: (property_identifier) @prop)
        (#match? @prop "^(innerHTML|outerHTML)$")
      ) @assign
    `,
    predicate: (_m, node) => {
      const rhs = node.childForFieldName('right');
      if (!rhs || rhs.type === 'string' || /^['"`]\s*['"`]$/.test(rhs.text)) return false;
      const rhsText = rhs.text;
      // If template/expr contains no interpolations or all interpolations are HTML-escaped / numeric, do not flag false XSS
      const exprSlots = Array.from(rhsText.matchAll(/\$\{([^}]+)\}/g)).map((x) => x[1] ?? '');
      if (rhs.type === 'template_string' && exprSlots.length === 0) return false;
      if (
        exprSlots.length > 0 &&
        exprSlots.every((slot) =>
          /\bescapeHtml\b|\bDOMPurify\.sanitize\b|\brenderMarkdown|\biconSvg\(|\bNumber\(|\bMath\.|\.toFixed\(|\b(?:len|length|count|score|percent|pct|sizeInfo|width|height|top|left|order|size|progress)\b/i.test(
            slot
          )
        )
      ) {
        return false;
      }
      if (/^(?:DOMPurify\.sanitize|escapeHtml|iconSvg|renderMarkdownChunkToHtml)\s*\(/.test(rhsText.trim())) return false;
      if (/^(?:safeHtml|prevHtml|svg|graphDeltaSummaryHtml|summaryChips|routeOptsHtml|archSummaryHtml)$/.test(rhsText.trim())) return false;
      if (rhs.type === 'ternary_expression' && /^[^?]+\?\s*['"][^'"]*['"]\s*:\s*['"][^'"]*['"]$/.test(rhsText.trim())) return false;
      return true;
    },
    message: 'Dynamic HTML assigned to `.innerHTML`/`.outerHTML` sink (DOM XSS risk).',
    suggestion: 'Use `.textContent`, DOMPurify sanitization, or structured DOM `createElement`/`appendChild` APIs.'
  },
  {
    id: 'CP-AST-XSS-DOCWRITE',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-79',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression
          object: (identifier) @obj
          property: (property_identifier) @prop)
        (#eq? @obj "document")
        (#match? @prop "^(write|writeln)$")
      ) @call
    `,
    message: 'Unsafe `document.write`/`writeln` DOM injection call.',
    suggestion: 'Render content safely via `.textContent` or declarative DOM APIs.'
  },
  {
    id: 'CP-AST-EXEC-EVAL',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-95',
    captureName: 'call',
    query: `
      (call_expression
        function: (identifier) @fn
        arguments: (arguments (_) @arg)
        (#eq? @fn "eval")
      ) @call
    `,
    predicate: (m) => captureNode(m, 'arg')?.type !== 'string',
    message: 'Dynamic `eval()` invocation enables arbitrary code execution.',
    suggestion: 'Replace `eval()` with explicit parsing (`JSON.parse`) or structured dispatch.'
  },
  {
    id: 'CP-AST-EXEC-FUNCTION',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-95',
    captureName: 'expr',
    query: `
      (new_expression
        constructor: (identifier) @ctor
        (#eq? @ctor "Function")
      ) @expr
    `,
    message: 'Dynamic `new Function(...)` constructor compiles strings into executable code.',
    suggestion: 'Avoid dynamic function generation; use static typed helpers.'
  },
  {
    id: 'CP-AST-CMD-EXEC',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (call_expression
        function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
        arguments: (arguments (_) @cmd)
        (#match? @fn "^(exec|execSync)$")
      ) @call
    `,
    predicate: (m, node) => {
      const arg = captureNode(m, 'cmd');
      if (!arg) return false;
      const fnNode = node.childForFieldName('function');
      if (!fnNode) return false;
      // Member calls like regex.exec(str) or db.exec(sql) are NEVER OS shell invocations unless object is child_process/cp
      if (fnNode.type === 'member_expression') {
        const objText = fnNode.childForFieldName('object')?.text ?? '';
        if (!/^(?:child_process|cp|shell|proc|subproc)$/i.test(objText)) {
          return false;
        }
      }
      return (
        arg.type === 'template_string' && arg.text.includes('${')
      ) || arg.type === 'binary_expression' || arg.type === 'identifier';
    },
    message: 'Shell command executed via `exec`/`execSync` with dynamic input (command injection risk).',
    suggestion: 'Use `execFile`/`spawn` with explicit argument arrays (`shell: false`).'
  },
  {
    id: 'CP-AST-REACT-USEEFFECT',
    severity: 'medium',
    category: 'performance',
    captureName: 'call',
    query: `
      (call_expression
        function: (identifier) @hook
        arguments: (arguments (arrow_function body: (statement_block) @body))
        (#eq? @hook "useEffect")
      ) @call
    `,
    predicate: (m) => {
      const body = captureNode(m, 'body')?.text ?? '';
      return /(?:addEventListener|setInterval|\.subscribe\()/.test(body) && !/\breturn\s*(?:\(|function)/.test(body);
    },
    message: 'React `useEffect` registers listener/interval/subscription without returning a cleanup callback.',
    suggestion: 'Return `() => { removeEventListener / clearInterval / unsubscribe }` from `useEffect` to prevent memory leaks.'
  },
  {
    id: 'CP-AST-EMPTY-CATCH',
    severity: 'high',
    category: 'reliability',
    cwe: 'CWE-390',
    captureName: 'catch',
    query: `
      (catch_clause
        body: (statement_block) @body
      ) @catch
    `,
    predicate: (m, _n, file) => {
      const body = captureNode(m, 'body');
      if (!body || body.namedChildren.length > 0) return false;
      return !/\.test\.|\.spec\.|__tests__/i.test(file);
    },
    message: 'Empty `catch` block silently swallows runtime exceptions.',
    suggestion: 'Log, handle explicitly, or rethrow errors cleanly — especially in auth/DB/finance paths.'
  },
  {
    id: 'CP-AST-UNAWAITED-MUTATION',
    severity: 'high',
    category: 'concurrency',
    captureName: 'call',
    query: `
      (expression_statement
        (call_expression
          function: (member_expression property: (property_identifier) @method)
        ) @call
        (#match? @method "^(save|update|delete|create|insert|transfer|charge|commit)$")
      )
    `,
    predicate: (_m, node, file) => {
      if (/\.test\.|\.spec\.|__tests__/i.test(file)) return false;
      const fnExpr = node.childForFieldName('function')?.text ?? '';
      const method = fnExpr.split('.').pop() ?? '';
      if (!/^(?:save|update|delete|create|insert|transfer|charge|commit)$/.test(method)) return false;
      // Synchronous Map/Set/Tree-sitter mutations or in-memory state patchers are not unawaited promises
      if (
        /\.delete$/i.test(fnExpr) ||
        /^this\.update$/i.test(fnExpr) ||
        /\.(?:updateState|setState)$/i.test(fnExpr) ||
        /\.(?:tree|parser|query|set|map|cache)\./i.test(fnExpr) ||
        /\b(?:hash|hasher|hmac|sha|cipher|decipher|crc|digest)\.update$/i.test(fnExpr)
      ) {
        return false;
      }
      return isInsideAsyncFunction(node) && !hasAwaitOrThenParent(node);
    },
    message: 'Async DB/state mutation called inside `async` function without `await` or `.catch()`.',
    suggestion: 'Await the mutation promise so errors propagate cleanly and race conditions do not occur.'
  },
  {
    id: 'CP-AST-TIMING-COMPARE',
    severity: 'high',
    category: 'auth',
    cwe: 'CWE-208',
    captureName: 'cmp',
    query: `
      (binary_expression
        left: (_) @left
        operator: ["===" "==" "!==" "!="]
        right: (_) @right
      ) @cmp
    `,
    predicate: (m, _n, file, content) => {
      if (/timingSafeEqual/i.test(content) || /\.test\.|\.spec\.|__tests__/i.test(file)) return false;
      const l = captureNode(m, 'left')?.text ?? '';
      const r = captureNode(m, 'right')?.text ?? '';
      const combined = `${l} ${r}`;
      const isSecretName = /\b(?:secret|hmac|signature|webhookSecret|expectedToken|expectedSignature|apiKey|digest)\b/i.test(combined);
      const comparedToNullOrBool = /\b(?:null|undefined|true|false)\b|['"]{2}|0/.test(l) || /\b(?:null|undefined|true|false)\b|['"]{2}|0/.test(r);
      return isSecretName && !comparedToNullOrBool;
    },
    message: 'Secret/signature/HMAC value compared with non-constant-time `===`/`==` operator.',
    suggestion: 'Compare secret tokens/HMAC signatures using `crypto.timingSafeEqual(Buffer.from(...), Buffer.from(...))`.'
  },
  {
    id: 'CP-AST-PROTO-POLLUTE',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-1321',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression
          object: (identifier) @obj
          property: (property_identifier) @prop)
        arguments: (arguments (_) (_) @src)
        (#eq? @obj "Object")
        (#eq? @prop "assign")
      ) @call
    `,
    predicate: (m) => /\breq\.(body|query|params)\b/.test(captureNode(m, 'src')?.text ?? ''),
    message: '`Object.assign(..., req.body/query)` risks prototype pollution (`__proto__`, `constructor`).',
    suggestion: 'Pick explicit schema-validated fields (`zod` / `structuredClone`) before merging.'
  },
  {
    id: 'CP-AST-SSRF-FETCH',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-918',
    captureName: 'call',
    query: `
      (call_expression
        function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
        arguments: (arguments (_) @urlArg)
        (#match? @fn "^(fetch|get|post|request)$")
      ) @call
    `,
    predicate: (m) => /\breq\.(body|query|params)\b/.test(captureNode(m, 'urlArg')?.text ?? ''),
    message: 'Outbound HTTP fetch passes unvalidated request input into target URL (SSRF risk).',
    suggestion: 'Validate hostnames against an allowlist and block loopback/RFC1918/metadata IPs (`169.254.169.254`).'
  },
  {
    id: 'CP-AST-PATH-TRAVERSAL',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-22',
    captureName: 'call',
    query: `
      (call_expression
        function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
        arguments: (arguments (_) @pathArg)
        (#match? @fn "^(readFile|readFileSync|writeFile|writeFileSync|sendFile|createReadStream)$")
      ) @call
    `,
    predicate: (m, node) => /\breq\.(body|query|params)\b/.test(node.text),
    message: 'Filesystem read/write uses raw HTTP request parameters (Path Traversal risk).',
    suggestion: 'Resolve with `path.resolve(root, input)` and verify containment inside root (`safeResolveInside`).'
  },
  {
    id: 'CP-AST-WEAK-HASH',
    severity: 'medium',
    category: 'security',
    cwe: 'CWE-328',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression property: (property_identifier) @fn)
        arguments: (arguments (string) @alg)
        (#eq? @fn "createHash")
      ) @call
    `,
    predicate: (m, node, file, content) => {
      const alg = captureNode(m, 'alg')?.text.toLowerCase() ?? '';
      if (!alg.includes('md5') && !alg.includes('sha1')) return false;
      const start = Math.max(0, node.startIndex - 140);
      const end = Math.min(content.length, node.endIndex + 140);
      const localWindow = `${file} ${content.slice(start, end)}`;
      // Ignore deterministic non-crypto cache/finding/content ID fingerprints (`.slice(0, 8..16)` on checksum/id/etag)
      if (/\.digest\(['"]hex['"]\)\.slice\(/.test(localWindow) && !/\b(?:password|passwd|hmac|signature|jwt|authToken|apiKey|secret)\b/i.test(localWindow)) {
        return false;
      }
      return /\b(?:password|passwd|secret|token|hmac|signature|auth|credential|session|apiKey)\b/i.test(localWindow);
    },
    message: 'Weak hash algorithm (`md5`/`sha1`) used in security/auth context.',
    suggestion: 'Use SHA-256/512 for digests or `scrypt`/`argon2id` for passwords.'
  },
  {
    id: 'CP-AST-TLS-DISABLED',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-295',
    captureName: 'pair',
    query: `
      (pair
        key: (property_identifier) @k
        value: (false) @v
        (#eq? @k "rejectUnauthorized")
      ) @pair
    `,
    message: 'TLS certificate verification explicitly disabled (`rejectUnauthorized: false`).',
    suggestion: 'Remove `rejectUnauthorized: false` or provide explicit custom CA certificates.'
  },
  {
    id: 'CP-AST-OPEN-REDIRECT',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-601',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression property: (property_identifier) @fn)
        arguments: (arguments (_) @arg)
        (#eq? @fn "redirect")
      ) @call
    `,
    predicate: (m) => /\breq\.(query|body|params)\b/.test(captureNode(m, 'arg')?.text ?? ''),
    message: 'HTTP redirect destination derived directly from request input (Open Redirect risk).',
    suggestion: 'Validate redirect targets against same-origin relative paths or an allowlist of origins.'
  },
  {
    id: 'CP-AST-CORS-WILDCARD',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-942',
    captureName: 'obj',
    query: `
      (object) @obj
    `,
    predicate: (_m, node) =>
      /origin\s*:\s*['"]\*['"]/.test(node.text) && /credentials\s*:\s*true/.test(node.text),
    message: 'CORS configuration combines wildcard `origin: "*"` with `credentials: true`.',
    suggestion: 'Restrict `origin` to explicit trusted origins when `credentials: true` is enabled.'
  },
  {
    id: 'CP-AST-JWT-NONE',
    severity: 'critical',
    category: 'auth',
    cwe: 'CWE-347',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression property: (property_identifier) @fn)
        (#match? @fn "^(verify|decode)$")
      ) @call
    `,
    predicate: (_m, node) =>
      /\bignoreExpiration\s*:\s*true\b/.test(node.text) || /algorithms\s*:\s*\[\s*['"]none['"]/i.test(node.text),
    message: 'JWT verification bypasses expiration or permits `none` algorithm.',
    suggestion: 'Enforce strong asymmetric/HMAC algorithms (e.g. `RS256`, `HS256`) and validate expiration.'
  },
  {
    id: 'CP-AST-NOSQL-WHERE',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-943',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression property: (property_identifier) @fn)
        arguments: (arguments (_) @q)
        (#match? @fn "^(find|findOne|deleteMany|updateOne)$")
      ) @call
    `,
    predicate: (m) => /\breq\.(body|query)\b/.test(captureNode(m, 'q')?.text ?? '') || /\$where/.test(captureNode(m, 'q')?.text ?? ''),
    message: 'Raw request object or `$where` passed to database query (NoSQL operator injection risk).',
    suggestion: 'Extract scalar fields with explicit Zod/type validation before querying.'
  },
  {
    id: 'CP-AST-DESERIALIZE-VM',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-94',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression
          object: (identifier) @obj
          property: (property_identifier) @fn)
        (#eq? @obj "vm")
        (#match? @fn "^(runInNewContext|runInThisContext|runInContext|Script)$")
      ) @call
    `,
    message: 'Node `vm` module executes code strings without process isolation (sandbox escape risk).',
    suggestion: 'Avoid executing untrusted code via Node `vm`; use WebAssembly or isolated subprocesses.'
  },
  {
    id: 'CP-AST-RANDOM-SECURITY',
    severity: 'medium',
    category: 'security',
    cwe: 'CWE-338',
    captureName: 'call',
    query: `
      (call_expression
        function: (member_expression
          object: (identifier) @obj
          property: (property_identifier) @fn)
        (#eq? @obj "Math")
        (#eq? @fn "random")
      ) @call
    `,
    predicate: (_m, node, file) => {
      const parentText = node.parent?.parent?.text ?? '';
      return /(?:token|secret|nonce|otp|salt|apiKey|session|csrf|password)/i.test(`${file} ${parentText}`);
    },
    message: '`Math.random()` is not cryptographically secure for tokens/secrets/nonces.',
    suggestion: 'Use `crypto.randomBytes()` or `crypto.randomUUID()`.'
  }
];

const TSX_RULES: ScmRule[] = [
  ...JS_TS_RULES,
  {
    id: 'CP-AST-XSS-DANGEROUSLY',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-79',
    captureName: 'attr',
    query: `
      (jsx_attribute
        (property_identifier) @name
        (#eq? @name "dangerouslySetInnerHTML")
      ) @attr
    `,
    predicate: (_m, node) => !/DOMPurify\.sanitize|sanitizeHtml/i.test(node.text),
    message: 'React `dangerouslySetInnerHTML` used without inline HTML sanitizer.',
    suggestion: 'Sanitize HTML through DOMPurify before passing to `dangerouslySetInnerHTML`, or render JSX nodes.'
  }
];

const PYTHON_RULES: ScmRule[] = [
  {
    id: 'CP-AST-SQLI-PY-FSTRING',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (call
        function: (attribute attribute: (identifier) @fn)
        arguments: (argument_list (string (interpolation)) @q)
        (#match? @fn "^(execute|executemany|raw)$")
      ) @call
    `,
    predicate: (m) => /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(captureNode(m, 'q')?.text ?? ''),
    message: 'Python f-string SQL query interpolated into DB `.execute()` call (SQL injection risk).',
    suggestion: 'Pass bound parameter tuples: `cursor.execute("SELECT ... WHERE id = %s", (user_id,))`.'
  },
  {
    id: 'CP-AST-CMD-PY-SHELL',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (call
        function: (attribute object: (identifier) @mod attribute: (identifier) @fn)
        arguments: (argument_list) @args
        (#match? @mod "^(subprocess|os)$")
        (#match? @fn "^(run|Popen|call|check_output|system)$")
      ) @call
    `,
    predicate: (m) => {
      const fn = captureNode(m, 'fn')?.text ?? '';
      const args = captureNode(m, 'args')?.text ?? '';
      return fn === 'system' || /\bshell\s*=\s*True\b/.test(args);
    },
    message: 'Python shell execution (`shell=True` or `os.system`) enables command injection.',
    suggestion: 'Use `subprocess.run([...], shell=False)` with explicit argument lists.'
  },
  {
    id: 'CP-AST-PY-BARE-EXCEPT',
    severity: 'medium',
    category: 'reliability',
    cwe: 'CWE-390',
    captureName: 'ex',
    query: `
      (except_clause
        (block (pass_statement))
      ) @ex
    `,
    message: 'Python `except ...: pass` silently ignores exceptions.',
    suggestion: 'Catch specific exception subclasses and log or handle failures cleanly.'
  },
  {
    id: 'CP-AST-INSECURE-YAML',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-502',
    captureName: 'call',
    query: `
      (call
        function: (attribute object: (identifier) @mod attribute: (identifier) @fn)
        arguments: (argument_list) @args
        (#eq? @mod "yaml")
        (#eq? @fn "load")
      ) @call
    `,
    predicate: (m) => !/SafeLoader|CSafeLoader/.test(captureNode(m, 'args')?.text ?? ''),
    message: '`yaml.load(...)` without `SafeLoader` allows arbitrary Python object deserialization.',
    suggestion: 'Use `yaml.safe_load(...)`.'
  },
  {
    id: 'CP-AST-PICKLE-LOADS',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-502',
    captureName: 'call',
    query: `
      (call
        function: (attribute object: (identifier) @mod attribute: (identifier) @fn)
        (#eq? @mod "pickle")
        (#match? @fn "^(load|loads)$")
      ) @call
    `,
    message: '`pickle.load`/`loads` executes arbitrary code when given untrusted bytes.',
    suggestion: 'Deserialize structured JSON (`json.loads`) instead of `pickle`.'
  },
  {
    id: 'CP-AST-TLS-DISABLED-PY',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-295',
    captureName: 'call',
    query: `
      (call
        function: (attribute object: (identifier) @mod)
        arguments: (argument_list (keyword_argument name: (identifier) @kw value: (false)))
        (#eq? @mod "requests")
        (#eq? @kw "verify")
      ) @call
    `,
    message: 'Python `requests` disables TLS certificate validation (`verify=False`).',
    suggestion: 'Remove `verify=False` or pass a CA bundle path.'
  }
];

const GO_RULES: ScmRule[] = [
  {
    id: 'CP-AST-SQLI-GO-SPRINTF',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (call_expression
        function: (selector_expression field: (field_identifier) @fn)
        arguments: (argument_list) @args
        (#match? @fn "^(Sprintf|Query|Exec|QueryRow)$")
      ) @call
    `,
    predicate: (m) => {
      const fn = captureNode(m, 'fn')?.text ?? '';
      const args = captureNode(m, 'args')?.text ?? '';
      if (fn === 'Sprintf') return /SELECT|INSERT|UPDATE|DELETE/i.test(args) && /%[sv]/.test(args);
      return /\+\s*[A-Za-z_]/.test(args) || /fmt\.Sprintf/.test(args);
    },
    message: 'Go SQL query constructed dynamically with `fmt.Sprintf` or string concatenation.',
    suggestion: 'Use parameterized SQL queries (`db.Query("SELECT ... WHERE id = $1", id)`).'
  },
  {
    id: 'CP-AST-SQLI-GO-CONCAT',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'bin',
    query: `
      (binary_expression
        left: (_) @left
        right: (_) @right
      ) @bin
    `,
    predicate: (m) => {
      const full = captureNode(m, 'bin')?.text ?? '';
      const hasPlus = full.includes('+');
      const hasSql = /["'`]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(full);
      const right = captureNode(m, 'right');
      const left = captureNode(m, 'left');
      const hasDynamicOperand =
        right?.type === 'identifier' ||
        right?.type === 'selector_expression' ||
        left?.type === 'identifier' ||
        left?.type === 'selector_expression';
      return hasPlus && hasSql && hasDynamicOperand;
    },
    message: 'Go SQL statement built by concatenating dynamic identifier (`+`) instead of bind parameters.',
    suggestion: 'Use parameterized placeholders (`db.Query("SELECT ... WHERE id = $1", id)`).'
  },
  {
    id: 'CP-AST-CMD-GO-SH',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (call_expression
        function: (selector_expression operand: (identifier) @pkg field: (field_identifier) @fn)
        arguments: (argument_list) @args
        (#eq? @pkg "exec")
        (#match? @fn "^(Command|CommandContext)$")
      ) @call
    `,
    predicate: (m) => /["'](?:sh|bash|cmd)["']\s*,\s*["']-c["']/.test(captureNode(m, 'args')?.text ?? ''),
    message: 'Go `exec.Command` invokes an interactive shell (`sh -c`), risking command injection.',
    suggestion: 'Execute target binaries directly without `sh -c` and pass arguments separately.'
  }
];

const JAVA_RULES: ScmRule[] = [
  {
    id: 'CP-AST-SQLI-JAVA',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (method_invocation
        name: (identifier) @fn
        arguments: (argument_list) @args
        (#match? @fn "^(executeQuery|executeUpdate|execute|createNativeQuery)$")
      ) @call
    `,
    predicate: (m) => /\+\s*[A-Za-z_]/.test(captureNode(m, 'args')?.text ?? ''),
    message: 'Java JDBC/JPA SQL query concatenates dynamic strings instead of using PreparedStatement bindings.',
    suggestion: 'Use parameterized `PreparedStatement` placeholders (`?`) or named JPA parameters.'
  },
  {
    id: 'CP-AST-CMD-JAVA',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (method_invocation
        name: (identifier) @fn
        arguments: (argument_list) @args
        (#eq? @fn "exec")
      ) @call
    `,
    predicate: (m) => /Runtime|sh\s+-c|cmd\.exe|\+/.test(captureNode(m, 'call')?.parent?.text ?? captureNode(m, 'args')?.text ?? ''),
    message: 'Java `Runtime.exec` executes OS commands with dynamic input, risking command injection.',
    suggestion: 'Use `ProcessBuilder` with fixed argv arrays and strict input allowlisting.'
  }
];

const CSHARP_RULES: ScmRule[] = [
  {
    id: 'CP-AST-SQLI-CSHARP',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    captureName: 'call',
    query: `
      (invocation_expression
        function: (member_access_expression name: (identifier) @fn)
        arguments: (argument_list) @args
        (#match? @fn "^(ExecuteReader|ExecuteNonQuery|FromSqlRaw|ExecuteSqlRaw)$")
      ) @call
    `,
    predicate: (m) => {
      const text = captureNode(m, 'call')?.text ?? '';
      return /\$\"|string\.Format|\+/.test(text) || /SqlCommand/.test(captureNode(m, 'call')?.parent?.text ?? '');
    },
    message: 'C# raw SQL command uses string interpolation/concatenation instead of `SqlParameter` bindings.',
    suggestion: 'Use `FromSqlInterpolated` or explicit `SqlParameter` parameters.'
  },
  {
    id: 'CP-AST-CMD-CSHARP',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (invocation_expression
        function: (member_access_expression name: (identifier) @fn)
        arguments: (argument_list) @args
        (#eq? @fn "Start")
      ) @call
    `,
    predicate: (m) => /Process\.Start/i.test(captureNode(m, 'call')?.text ?? '') && /cmd|bash|sh\b|\+/.test(captureNode(m, 'args')?.text ?? ''),
    message: 'C# `Process.Start` spawns shell command with dynamic arguments.',
    suggestion: 'Pass fixed binary name with `UseShellExecute = false` and `ArgumentList`.'
  }
];

const RUST_RULES: ScmRule[] = [
  {
    id: 'CP-AST-RUST-UNSAFE',
    severity: 'medium',
    category: 'security',
    cwe: 'CWE-119',
    captureName: 'u',
    query: `(unsafe_block) @u`,
    predicate: () => true,
    message: 'Rust `unsafe` block bypasses borrow-checker memory safety guarantees.',
    suggestion: 'Minimize `unsafe` scope, document SAFETY invariants, or replace with safe abstractions.'
  }
];

const PHP_RULES: ScmRule[] = [
  {
    id: 'CP-AST-PHP-DANGEROUS',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-94',
    captureName: 'call',
    query: `
      (function_call_expression
        function: (name) @fn
        (#match? @fn "^(shell_exec|exec|system|passthru|eval|unserialize)$")
      ) @call
    `,
    predicate: () => true,
    message: 'PHP dangerous OS execution / code evaluation / unsafe `unserialize()` call.',
    suggestion: 'Avoid `eval`/`unserialize`; use `json_decode()` or parameterized process wrappers with `escapeshellarg()`.'
  }
];

const KOTLIN_RULES: ScmRule[] = [
  {
    id: 'CP-AST-KOTLIN-EXEC',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-78',
    captureName: 'call',
    query: `
      (call_expression
        (navigation_expression (navigation_suffix (simple_identifier) @fn))
        (#match? @fn "^(exec|rawQuery|execSQL)$")
      ) @call
    `,
    predicate: () => true,
    message: 'Kotlin dynamic OS process or raw SQL execution (`exec`/`rawQuery`/`execSQL`).',
    suggestion: 'Prefer parameterized SQL queries or fixed `ProcessBuilder` arguments.'
  }
];

function rulesForLanguage(lang: string): ScmRule[] {
  switch (lang) {
    case 'typescript':
    case 'javascript':
      return JS_TS_RULES;
    case 'tsx':
      return TSX_RULES;
    case 'python':
      return PYTHON_RULES;
    case 'go':
      return GO_RULES;
    case 'java':
      return JAVA_RULES;
    case 'csharp':
      return CSHARP_RULES;
    case 'rust':
      return RUST_RULES;
    case 'php':
      return PHP_RULES;
    case 'kotlin':
      return KOTLIN_RULES;
    default:
      return [];
  }
}

const parserByLangCache = new Map<string, Parser>();
const compiledQueryCache = new Map<string, Map<string, Parser.Query | null>>();

function getCachedLanguageParser(lang: string, languageObj: Parser.Language): Parser {
  let parser = parserByLangCache.get(lang);
  if (!parser) {
    parser = new Parser();
    parser.setLanguage(languageObj);
    parserByLangCache.set(lang, parser);
  }
  return parser;
}

function getCompiledRuleQuery(
  lang: string,
  languageObj: Parser.Language,
  rule: ScmRule
): Parser.Query | null {
  let langMap = compiledQueryCache.get(lang);
  if (!langMap) {
    langMap = new Map<string, Parser.Query | null>();
    compiledQueryCache.set(lang, langMap);
  }
  if (langMap.has(rule.id)) {
    return langMap.get(rule.id) ?? null;
  }
  let q: Parser.Query | null = null;
  try {
    q = languageObj.query(rule.query);
  } catch {
    q = null;
  }
  langMap.set(rule.id, q);
  return q;
}

/**
 * Execute compiled Tree-sitter S-expression structural queries against source files,
 * ignoring comments, docstrings, and inert literals.
 */
export async function runAstQueryRules(file: string, content: string): Promise<NormalizedDiagnostic[]> {
  const posix = file.replace(/\\/g, '/');
  // Never flag test suites, benchmark fixtures, minified bundles, or CodePulse's own SAST/detector rule tables
  if (
    /(?:^|\/)(?:__tests__|tests?|e2e|benchmarks?|fixtures?|_astro|_next|dist|build|vendor)\/|(?:\.test\.|\.spec\.|_test\.|\.min\.)/i.test(posix) ||
    /(?:^|\/)(?:sast\/(?:ast-queries|builtin-rules|secret-registry)|audit\/(?:extended-detectors|variant-hunter))\.ts$/i.test(posix)
  ) {
    return [];
  }
  const ext = path.extname(file).toLowerCase();
  const loaded = await TreeSitterGraphIndexer.loadLanguageForExt(ext);
  if (!loaded) return [];

  const rules = rulesForLanguage(loaded.lang);
  if (rules.length === 0) return [];

  const parser = getCachedLanguageParser(loaded.lang, loaded.language);
  const diagnostics: NormalizedDiagnostic[] = [];
  const seen = new Set<string>();

  const tree = parser.parse(content);
  if (!tree) return [];

  try {
    for (const rule of rules) {
      const query = getCompiledRuleQuery(loaded.lang, loaded.language, rule);
      if (!query) continue;
      try {
        const matches = query.matches(tree.rootNode);
        for (const match of matches) {
          const target = captureNode(match, rule.captureName) ?? match.captures[0]?.node;
          if (!target) continue;
          if (rule.predicate && !rule.predicate(match, target, file, content)) continue;

          const lineStart = target.startPosition.row + 1;
          const lineEnd = target.endPosition.row + 1;
          const key = `${rule.id}:${lineStart}`;
          if (seen.has(key)) continue;
          seen.add(key);

          const calibratedSeverity =
            rule.id === 'CP-AST-EMPTY-CATCH' &&
            !/(?:^|\/)(?:auth|pay|payment|billing|stripe|wallet|ledger|checkout|refund|db|database|sql|migrations?|security|crypto|webhook|api)\b/i.test(posix)
              ? 'medium'
              : rule.severity;
          diagnostics.push({
            ruleId: rule.id,
            tool: 'codepulse-ast',
            severity: calibratedSeverity,
            category: rule.category,
            file,
            lineStart,
            lineEnd,
            columnStart: target.startPosition.column + 1,
            columnEnd: target.endPosition.column + 1,
            message: rule.cwe ? `[${rule.cwe}] ${rule.message}` : rule.message,
            suggestion: rule.suggestion,
            snippet: maskSecrets(target.text.split(/\r?\n/).slice(0, 3).join('\n').slice(0, 240))
          });
        }
      } catch {
        // Gracefully skip if a specific grammar match throws
      }
    }
  } finally {
    tree.delete();
  }

  return diagnostics;
}
