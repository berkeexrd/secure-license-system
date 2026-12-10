import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import {
  createCipheriv,
  createHash,
  createHmac,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
  X509Certificate,
} from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_E2E_ROOT = __dirname;
export const PYTHON_BIN = '/opt/pyenv/shims/python3';

export const TIER_THRESHOLDS = {
  1: 100,
  2: 100,
  3: 25,
  4: 12,
  total: 237,
  perFeature: 5,
};

export const REQUIRED_LIB_EXPORTS = {
  'env.mjs': [
    'REPO_ROOT',
    'getTestEnv',
    'uid',
    'uniquePrefix',
    'makeFingerprint',
    'makeComponents',
    'sleep',
  ],
  'server.mjs': [
    'getFreePort',
    'generateSelfSignedCert',
    'computeSpkiSha256',
    'runSeed',
    'waitForReady',
    'spawnIsolatedServer',
    'runServerBootAttempt',
  ],
  'crypto.mjs': [
    'ED25519_L',
    'constantTimeEqual',
    'randomNonce',
    'computeJwkThumbprint',
    'jwkToEd25519PublicKey',
    'parseLicenseSignatureHeader',
    'buildCanonicalSigningString',
    'verifySignedResponse',
    'verifyRfc9421Headers',
    'makeNonCanonicalEd25519Signature',
    'mutateKeyTypo',
    'normalizeVariantKey',
    'generateTotp',
    'parseOtpauthUri',
    'verifyStandardWebhook',
    'parseOfflineCertPem',
    'verifyAndDecryptOfflineCert',
    'canonicalJson',
    'deriveTlsSessionKey',
    'decryptTlsChunk',
  ],
  'http.mjs': ['HttpError', 'rawRequest', 'AdminClient', 'ClientApi'],
  'tls-client.mjs': ['encodeFrame', 'FrameDecoder', 'TlsLicenseClient'],
  'webhook-receiver.mjs': ['startWebhookReceiver'],
  'cli-runner.mjs': [
    'LICENSE_CLI_PATH',
    'PYTHON_BIN',
    'runProcess',
    'spawnProcess',
    'runLicenseCli',
    'runPlaywrightScript',
  ],
};

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'typeof',
  'void',
  'delete',
  'in',
  'instanceof',
  'new',
  'of',
  'await',
  'yield',
  'else',
  'do',
]);

const STMT_PAREN_KEYWORDS = new Set(['if', 'while', 'for', 'with', 'switch', 'catch']);

const EXPR_BRACE_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'typeof',
  'void',
  'delete',
  'in',
  'instanceof',
  'new',
  'of',
  'await',
  'yield',
]);

const EXPR_FN_PRECEDING_KEYWORDS = new Set([...EXPR_BRACE_PRECEDING_KEYWORDS, 'case']);

const REGEX_PRECEDING_PUNCT = new Set([
  '(',
  '[',
  '{',
  '${',
  ',',
  ';',
  ':',
  'LABEL_COLON',
  '=',
  '=>',
  '...',
  '!',
  '&',
  '|',
  '?',
  '~',
  '^',
  '+',
  '-',
  '*',
  '%',
  '<',
  '>',
  '/',
]);

const EXPR_BRACE_PRECEDING_PUNCT = new Set([
  '=',
  '(',
  '[',
  '${',
  ',',
  ':',
  '?',
  '...',
  '!',
  '&',
  '|',
  '~',
  '^',
  '+',
  '-',
  '*',
  '%',
  '<',
  '>',
  '/',
]);

const EXPR_FN_PRECEDING_PUNCT = new Set([...EXPR_BRACE_PRECEDING_PUNCT, '=>']);

const JS_IDENT_START = '(?:[A-Za-z_$]|\\\\u(?:[0-9a-fA-F]{4}|\\{[0-9a-fA-F]+\\}))';
const JS_IDENT_PART = '(?:[A-Za-z0-9_$]|\\\\u(?:[0-9a-fA-F]{4}|\\{[0-9a-fA-F]+\\}))';
const JS_IDENT_SRC = `${JS_IDENT_START}${JS_IDENT_PART}*`;
const JS_IDENT_FULL_RE = new RegExp(`^${JS_IDENT_SRC}$`);
const JS_IDENT_PREFIX_RE = new RegExp(`^(${JS_IDENT_SRC})`);

function decodeJsIdentifier(raw) {
  if (!raw || !raw.includes('\\')) return raw;
  return raw.replace(/\\u(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4}))/g, (full, braced, four) => {
    const cp = parseInt(braced || four, 16);
    if (!Number.isFinite(cp) || cp > 0x10ffff) return full;
    return String.fromCodePoint(cp);
  });
}

/**
 * Lexer-based JavaScript comment stripper that accurately skips single-quoted strings,
 * double-quoted strings, template literals (including nested `${...}` expressions),
 * and regex literals so URLs (`'http://...'`) and regexes (`/foo\/\/bar/`) are never corrupted.
 * Preserves newlines inside stripped block comments so line numbers stay accurate.
 *
 * @param {string} source
 * @param {{ maskStrings?: boolean }} [opts={}]
 * @returns {string}
 */
export function stripJsComments(source, { maskStrings = false } = {}) {
  const len = source.length;
  const out = [];
  const braceStack = [];
  const parenStack = [];
  const scopeStack = [];
  const pendingExprFnBodies = [];
  let rootTernary = 0;
  let i = 0;
  let lastToken = '';
  let lastWord = '';
  let asyncWasExpr = false;

  const isBraceScope = (k) => k === 'STMT' || k === 'EXPR_FN' || k === 'EXPR_OBJ' || k === 'TEMPLATE';
  const getTernary = () => (scopeStack.length > 0 ? scopeStack[scopeStack.length - 1].ternary : rootTernary);
  const incTernary = () => {
    if (scopeStack.length > 0) scopeStack[scopeStack.length - 1].ternary++;
    else rootTernary++;
  };
  const decTernary = () => {
    if (scopeStack.length > 0) scopeStack[scopeStack.length - 1].ternary--;
    else rootTernary--;
  };
  const resetTernary = () => {
    if (scopeStack.length > 0) scopeStack[scopeStack.length - 1].ternary = 0;
    else rootTernary = 0;
  };
  const inStmtScope = () => {
    if (scopeStack.length === 0) return true;
    const topKind = scopeStack[scopeStack.length - 1].kind;
    return topKind === 'STMT' || topKind === 'EXPR_FN';
  };
  const popScope = (matcher) => {
    for (let idx = scopeStack.length - 1; idx >= 0; idx--) {
      if (matcher(scopeStack[idx].kind)) {
        scopeStack.length = idx;
        return;
      }
    }
  };
  const isExprFnPosition = () =>
    EXPR_FN_PRECEDING_PUNCT.has(lastToken) ||
    (lastToken === 'WORD' && EXPR_FN_PRECEDING_KEYWORDS.has(lastWord));

  const canStartRegex = () => {
    if (!lastToken) return true;
    if (lastToken === 'STMT_PAREN' || lastToken === 'STMT_END') return true;
    if (REGEX_PRECEDING_PUNCT.has(lastToken)) return true;
    if (lastToken === 'WORD' && REGEX_PRECEDING_KEYWORDS.has(lastWord)) return true;
    return false;
  };

  const pushMaskedChar = (c) => {
    if (c === '\n' || c === '\r') out.push(c);
    else out.push(' ');
  };

  const pushEscape = () => {
    const c = source[i];
    if (maskStrings) {
      out.push(' ');
      if (i + 1 < len) {
        pushMaskedChar(source[i + 1]);
      }
    } else {
      out.push(c);
      if (i + 1 < len) out.push(source[i + 1]);
    }
    i += i + 1 < len ? 2 : 1;
  };

  const scanTemplateSegment = () => {
    while (i < len) {
      const c = source[i];
      if (c === '\\') {
        pushEscape();
        continue;
      }
      if (c === '`') {
        out.push('`');
        i++;
        lastToken = 'LITERAL';
        lastWord = '';
        asyncWasExpr = false;
        break;
      }
      if (c === '$' && source[i + 1] === '{') {
        out.push('$', '{');
        i += 2;
        braceStack.push('TEMPLATE');
        scopeStack.push({ kind: 'TEMPLATE', ternary: 0 });
        lastToken = '${';
        lastWord = '';
        asyncWasExpr = false;
        break;
      }
      if (maskStrings) pushMaskedChar(c);
      else out.push(c);
      i++;
    }
  };

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    // Single-line comment // (strict 1-to-1 length preservation)
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && source[i] !== '\n') {
        out.push(source[i] === '\r' ? '\r' : ' ');
        i++;
      }
      continue;
    }

    // Multi-line comment /* ... */ (strict 1-to-1 length preservation)
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < len) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        pushMaskedChar(source[i]);
        i++;
      }
      continue;
    }

    // Quoted strings: '...' or "..."
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      out.push(quote);
      i++;
      while (i < len) {
        const c = source[i];
        if (c === '\\') {
          pushEscape();
          continue;
        }
        if (c === quote) {
          out.push(quote);
          i++;
          break;
        }
        if (maskStrings) pushMaskedChar(c);
        else out.push(c);
        i++;
      }
      lastToken = 'LITERAL';
      lastWord = '';
      asyncWasExpr = false;
      continue;
    }

    // Template literal `...` (and resumption after `${...}`)
    if (ch === '`') {
      out.push('`');
      i++;
      scanTemplateSegment();
      continue;
    }

    // Track statement blocks, expression function/class bodies, object literals, and template `${...}` braces
    if (ch === '{') {
      let braceKind;
      const topPending = pendingExprFnBodies[pendingExprFnBodies.length - 1];
      if (
        topPending &&
        topPending.braceDepth === braceStack.length &&
        topPending.parenDepth === parenStack.length
      ) {
        pendingExprFnBodies.pop();
        braceKind = 'EXPR_FN';
      } else {
        const isExprBrace =
          EXPR_BRACE_PRECEDING_PUNCT.has(lastToken) ||
          (lastToken === 'WORD' && EXPR_BRACE_PRECEDING_KEYWORDS.has(lastWord));
        braceKind = isExprBrace ? 'EXPR_OBJ' : 'STMT';
      }
      braceStack.push(braceKind);
      scopeStack.push({ kind: braceKind, ternary: 0 });
      out.push('{');
      lastToken = '{';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    if (ch === '}') {
      const kind = braceStack.pop();
      popScope(isBraceScope);
      while (
        pendingExprFnBodies.length > 0 &&
        pendingExprFnBodies[pendingExprFnBodies.length - 1].braceDepth > braceStack.length
      ) {
        pendingExprFnBodies.pop();
      }
      out.push('}');
      i++;
      if (kind === 'TEMPLATE') {
        scanTemplateSegment();
        continue;
      }
      lastToken = kind === 'STMT' ? 'STMT_END' : '}';
      lastWord = '';
      asyncWasExpr = false;
      continue;
    }

    // Track control-flow statement header parens (`if (...)`, `while (...)`, `for (...)`, `with (...)`, etc.)
    if (ch === '(') {
      const isStmtParen = lastToken === 'WORD' && STMT_PAREN_KEYWORDS.has(lastWord);
      parenStack.push(isStmtParen ? 'STMT' : 'EXPR');
      scopeStack.push({ kind: '(', ternary: 0 });
      out.push('(');
      lastToken = '(';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    if (ch === ')') {
      const kind = parenStack.pop();
      popScope((k) => k === '(');
      while (
        pendingExprFnBodies.length > 0 &&
        pendingExprFnBodies[pendingExprFnBodies.length - 1].parenDepth > parenStack.length
      ) {
        pendingExprFnBodies.pop();
      }
      out.push(')');
      lastToken = kind === 'STMT' ? 'STMT_PAREN' : ')';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    if (ch === '[') {
      scopeStack.push({ kind: '[', ternary: 0 });
      out.push('[');
      lastToken = '[';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    if (ch === ']') {
      popScope((k) => k === '[');
      out.push(']');
      lastToken = ']';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    // Arrow token `=>` (regex may follow, and `{` after `=>` opens a function body block)
    if (ch === '=' && next === '>') {
      out.push('=', '>');
      lastToken = '=>';
      lastWord = '';
      asyncWasExpr = false;
      i += 2;
      continue;
    }

    // Spread / rest token `...`
    if (ch === '.' && next === '.' && source[i + 2] === '.') {
      out.push('.', '.', '.');
      lastToken = '...';
      lastWord = '';
      asyncWasExpr = false;
      i += 3;
      continue;
    }

    // Optional chaining `?.` (unless followed by a digit as in `a?.5:1`), nullish `??`, or ternary `?`
    if (ch === '?' && next === '.' && !(i + 2 < len && /[0-9]/.test(source[i + 2]))) {
      out.push('?', '.');
      lastToken = '.';
      lastWord = '';
      asyncWasExpr = false;
      i += 2;
      continue;
    }

    if (ch === '?' && next === '?') {
      out.push('?', '?');
      lastToken = '?';
      lastWord = '';
      asyncWasExpr = false;
      i += 2;
      continue;
    }

    if (ch === '?') {
      incTernary();
      out.push('?');
      lastToken = '?';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    // Colon: distinguish ternary/object-literal `:` from statement label / `case` / `default` `:`
    if (ch === ':') {
      out.push(':');
      if (getTernary() > 0) {
        decTernary();
        lastToken = ':';
      } else if (inStmtScope()) {
        lastToken = 'LABEL_COLON';
      } else {
        lastToken = ':';
      }
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    // Semicolon resets unclosed ternary state and stale pending function/class expression markers at current depth
    if (ch === ';') {
      resetTernary();
      while (
        pendingExprFnBodies.length > 0 &&
        pendingExprFnBodies[pendingExprFnBodies.length - 1].braceDepth === braceStack.length &&
        pendingExprFnBodies[pendingExprFnBodies.length - 1].parenDepth === parenStack.length
      ) {
        pendingExprFnBodies.pop();
      }
      out.push(';');
      lastToken = ';';
      lastWord = '';
      asyncWasExpr = false;
      i++;
      continue;
    }

    // Regex literal /.../flags
    if (ch === '/' && canStartRegex()) {
      out.push('/');
      i++;
      let inCharClass = false;
      while (i < len) {
        const c = source[i];
        if (c === '\\') {
          pushEscape();
          continue;
        }
        if (c === '[') inCharClass = true;
        else if (c === ']') inCharClass = false;
        else if (c === '/' && !inCharClass) {
          out.push('/');
          i++;
          while (i < len && /[a-z]/i.test(source[i])) {
            out.push(source[i]);
            i++;
          }
          break;
        } else if (c === '\n') {
          // Not a valid single-line regex; bail gracefully
          out.push('\n');
          i++;
          break;
        }
        if (maskStrings) pushMaskedChar(c);
        else out.push(c);
        i++;
      }
      lastToken = 'LITERAL';
      lastWord = '';
      asyncWasExpr = false;
      continue;
    }

    // Increment / decrement operators (++ / --): distinguish postfix from prefix so `a++ / 2` is division
    if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      const canBePostfix =
        lastToken === 'LITERAL' ||
        lastToken === ')' ||
        lastToken === ']' ||
        lastToken === 'POSTFIX' ||
        (lastToken === 'WORD' && !REGEX_PRECEDING_KEYWORDS.has(lastWord));
      out.push(ch, next);
      lastToken = canBePostfix ? 'POSTFIX' : `${ch}${next}`;
      lastWord = '';
      asyncWasExpr = false;
      i += 2;
      continue;
    }

    // Identifiers / keywords (including Unicode escapes \uHHHH / \u{H...} without touching braceStack)
    if (
      /[A-Za-z_$]/.test(ch) ||
      (ch === '\\' && next === 'u' && /^\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/.test(source.slice(i)))
    ) {
      const start = i;
      while (i < len) {
        if (/[A-Za-z0-9_$]/.test(source[i])) {
          out.push(source[i]);
          i++;
          continue;
        }
        if (source[i] === '\\' && source[i + 1] === 'u') {
          const uMatch = /^\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/.exec(source.slice(i));
          if (uMatch) {
            for (let k = 0; k < uMatch[0].length; k++) {
              out.push(uMatch[0][k]);
            }
            i += uMatch[0].length;
            continue;
          }
        }
        break;
      }
      const word = decodeJsIdentifier(source.slice(start, i));
      if (lastToken === '.') {
        lastWord = '';
        asyncWasExpr = false;
      } else if (word === 'await' && lastToken === 'WORD' && lastWord === 'for') {
        lastWord = 'for';
        asyncWasExpr = false;
      } else if (word === 'async') {
        asyncWasExpr = isExprFnPosition();
        lastWord = 'async';
      } else {
        if (word === 'function') {
          const exprFn = lastToken === 'WORD' && lastWord === 'async' ? asyncWasExpr : isExprFnPosition();
          if (exprFn) {
            pendingExprFnBodies.push({ braceDepth: braceStack.length, parenDepth: parenStack.length });
          }
        } else if (word === 'class') {
          if (isExprFnPosition()) {
            pendingExprFnBodies.push({ braceDepth: braceStack.length, parenDepth: parenStack.length });
          }
        }
        asyncWasExpr = false;
        lastWord = word;
      }
      lastToken = 'WORD';
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      while (i < len && /[0-9a-zA-Z_.]/.test(source[i])) {
        out.push(source[i]);
        i++;
      }
      lastToken = 'LITERAL';
      lastWord = '';
      asyncWasExpr = false;
      continue;
    }

    // Whitespace (preserves asyncWasExpr across `async /* comment */ function`)
    if (/\s/.test(ch)) {
      out.push(ch);
      i++;
      continue;
    }

    out.push(ch);
    lastToken = ch;
    lastWord = '';
    asyncWasExpr = false;
    i++;
  }

  return out.join('');
}

function lineNumberAt(str, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < str.length; i++) {
    if (str[i] === '\n') line++;
  }
  return line;
}

function skipWsOnly(str, pos) {
  let i = pos;
  while (i < str.length && /\s/.test(str[i])) i++;
  return i;
}

function readJsStringLiteral(str, pos) {
  const quote = str[pos];
  if (quote !== '\'' && quote !== '"' && quote !== '`') return null;
  let i = pos + 1;
  let value = '';
  while (i < str.length) {
    const c = str[i];
    if (c === '\\') {
      const next = str[i + 1];
      if (next === undefined) return null;
      if (next === '\n' || next === '\u2028' || next === '\u2029') {
        i += 2;
        continue;
      }
      if (next === '\r') {
        i += str[i + 2] === '\n' ? 3 : 2;
        continue;
      }
      if (next === 'n') {
        value += '\n';
        i += 2;
        continue;
      }
      if (next === 'r') {
        value += '\r';
        i += 2;
        continue;
      }
      if (next === 't') {
        value += '\t';
        i += 2;
        continue;
      }
      if (next === 'b') {
        value += '\b';
        i += 2;
        continue;
      }
      if (next === 'f') {
        value += '\f';
        i += 2;
        continue;
      }
      if (next === 'v') {
        value += '\v';
        i += 2;
        continue;
      }
      if (next === '0' && !/[0-9]/.test(str[i + 2] || '')) {
        value += '\0';
        i += 2;
        continue;
      }
      if (next === 'x' && i + 3 < str.length) {
        const hex = str.slice(i + 2, i + 4);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          value += String.fromCharCode(parseInt(hex, 16));
          i += 4;
          continue;
        }
      }
      if (next === 'u') {
        if (str[i + 2] === '{') {
          const closeBrace = str.indexOf('}', i + 3);
          if (closeBrace !== -1) {
            const hex = str.slice(i + 3, closeBrace);
            if (/^[0-9a-fA-F]+$/.test(hex)) {
              const cp = parseInt(hex, 16);
              if (cp <= 0x10ffff) {
                value += String.fromCodePoint(cp);
                i = closeBrace + 1;
                continue;
              }
            }
          }
        } else if (i + 5 < str.length) {
          const hex = str.slice(i + 2, i + 6);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            value += String.fromCharCode(parseInt(hex, 16));
            i += 6;
            continue;
          }
        }
      }
      value += next;
      i += 2;
      continue;
    }
    if (c === quote) {
      return { value, end: i + 1 };
    }
    value += c;
    i++;
  }
  return null;
}

function findMatchingDelim(masked, openPos, openChar, closeChar) {
  let depth = 0;
  for (let i = openPos; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelArgRanges(masked, startPos, endPos) {
  const ranges = [];
  let segStart = startPos;
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  for (let i = startPos; i < endPos; i++) {
    const ch = masked[i];
    if (ch === '(') paren++;
    else if (ch === ')') paren--;
    else if (ch === '{') brace++;
    else if (ch === '}') brace--;
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket--;
    else if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
      ranges.push({ start: segStart, end: i });
      segStart = i + 1;
    }
  }
  ranges.push({ start: segStart, end: endPos });
  if (ranges.length > 1) {
    const last = ranges[ranges.length - 1];
    if (masked.slice(last.start, last.end).trim().length === 0) {
      ranges.pop();
    }
  }
  return ranges;
}

function readStaticStringAt(code, masked, quotePos) {
  const q = masked[quotePos];
  if (q !== '\'' && q !== '"' && q !== '`') return null;
  let i = quotePos + 1;
  while (i < masked.length) {
    if (q === '`' && masked[i] === '$' && masked[i + 1] === '{') {
      return null;
    }
    if (masked[i] === q) {
      const lit = readJsStringLiteral(code, quotePos);
      if (!lit) return null;
      return { value: lit.value, end: i + 1 };
    }
    i++;
  }
  return null;
}

function inferTierFromPath(filePath) {
  const normalized = String(filePath || '').replace(/\\/g, '/');
  const m = /(?:^|\/)tier([1-4])\//.exec(normalized);
  return m ? Number(m[1]) : null;
}

function parseTestId(name) {
  const t12 = /^(T[12]-F(0[1-9]|1[0-9]|20)-(\d{2,}))(?:\s*:|$)/.exec(name);
  if (t12) {
    return {
      id: t12[1],
      tier: Number(t12[1][1]),
      feature: `F${t12[2]}`,
    };
  }
  const t34 = /^(T([34])-(\d{2,}))(?:\s*:|$)/.exec(name);
  if (t34) {
    return {
      id: t34[1],
      tier: Number(t34[2]),
      feature: null,
    };
  }
  return null;
}

function extractTestsDetailed(code, masked) {
  const tests = [];
  const callRe = /(?:^|[^\w$.])(test|it)\s*\(/gm;
  let match;

  while ((match = callRe.exec(masked)) !== null) {
    const openParenPos = match.index + match[0].length - 1;
    const closeParenPos = findMatchingDelim(masked, openParenPos, '(', ')');
    if (closeParenPos === -1) continue;

    const line = lineNumberAt(masked, openParenPos);
    const argRanges = splitTopLevelArgRanges(masked, openParenPos + 1, closeParenPos);
    if (argRanges.length < 2) continue;

    const firstRaw = code.slice(argRanges[0].start, argRanges[0].end).trim();
    const strLit = readJsStringLiteral(firstRaw, 0);
    if (!strLit) continue;

    const lastRange = argRanges[argRanges.length - 1];
    const name = strLit.value;
    const callbackText = code.slice(lastRange.start, lastRange.end).trim();
    const maskedCallbackText = masked.slice(lastRange.start, lastRange.end).trim();
    tests.push({
      name,
      line,
      callbackText,
      maskedCallbackText,
      parsedId: parseTestId(name),
    });
  }

  return tests;
}

/**
 * Extract all top-level `test(...)` / `it(...)` declarations from a test file's source.
 * Runs structural matching on comment+string+regex-masked code with exact 1-to-1 offsets
 * into comment-stripped code so regexes and string literals can never break extraction.
 *
 * @param {string} source
 * @returns {Array<{ name: string, line: number, callbackText: string, parsedId: { id: string, tier: number, feature: string|null } | null }>}
 */
export function extractTestsFromSource(source) {
  const code = stripJsComments(source);
  const masked = stripJsComments(source, { maskStrings: true });
  return extractTestsDetailed(code, masked).map(({ name, line, callbackText, parsedId }) => ({
    name,
    line,
    callbackText,
    parsedId,
  }));
}

function findTopLevelArrow(masked) {
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  for (let i = 0; i < masked.length - 1; i++) {
    const ch = masked[i];
    if (ch === '(') paren++;
    else if (ch === ')') paren--;
    else if (ch === '{') brace++;
    else if (ch === '}') brace--;
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket--;
    else if (ch === '=' && masked[i + 1] === '>' && paren === 0 && brace === 0 && bracket === 0) {
      return i;
    }
  }
  return -1;
}

function isEmptyOrTrivialCallback(maskedCallbackText) {
  let trimmed = maskedCallbackText.trim();
  while (trimmed.startsWith('(') && findMatchingDelim(trimmed, 0, '(', ')') === trimmed.length - 1) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  if (!trimmed) return true;

  // Function expression: skip parameter list `( ... )` before locating body `{ ... }`
  const fnMatch = /^(?:async\s+)?function\b/.test(trimmed);
  if (fnMatch) {
    const openParen = trimmed.indexOf('(');
    if (openParen === -1) return false;
    const closeParen = findMatchingDelim(trimmed, openParen, '(', ')');
    if (closeParen === -1) return false;
    const braceStart = skipWsOnly(trimmed, closeParen + 1);
    if (trimmed[braceStart] !== '{') return false;
    const braceEnd = findMatchingDelim(trimmed, braceStart, '{', '}');
    if (braceEnd === -1) return false;
    const body = trimmed.slice(braceStart + 1, braceEnd).trim();
    return body.length === 0 || /^[;\s]+$/.test(body);
  }

  // Arrow function: find top-level `=>` at (), {}, [] depth 0 (safe for default arrow params like `(t = () => {}) => { ... }`)
  const arrowIdx = findTopLevelArrow(trimmed);
  if (arrowIdx !== -1) {
    const afterArrow = trimmed.slice(arrowIdx + 2).trim();
    if (afterArrow.startsWith('{')) {
      const braceEnd = findMatchingDelim(afterArrow, 0, '{', '}');
      if (braceEnd === -1) return false;
      const body = afterArrow.slice(1, braceEnd).trim();
      return body.length === 0 || /^[;\s]+$/.test(body);
    }
    // Expression-body arrow returning trivial constant
    if (/^(?:undefined|null|true|false|0|''|""|\(\s*\))$/.test(afterArrow)) {
      return true;
    }
  }

  return false;
}

function extractImportSpecifiers(code, masked) {
  const specs = [];
  let m;

  // 1. Side-effect static import: `import 'foo'` or `import'foo'`
  const sideEffectRe = /(?:^|[^\w$.])import\s*(?=['"])/gm;
  while ((m = sideEffectRe.exec(masked)) !== null) {
    const quotePos = m.index + m[0].length;
    const lit = readStaticStringAt(code, masked, quotePos);
    if (lit) {
      specs.push({ specifier: lit.value, line: lineNumberAt(masked, quotePos), dynamic: false });
    }
  }

  // 2. Static import/export ... from '...' (supports zero-space syntax like `import{x}from'...'`)
  const staticFromRe =
    /(?:^|[^\w$.])(?:import|export)(?:\s+|\s*(?=[{*]))(?:(?!\b(?:import|export)\b)[^;=()])*?(?:\s+|(?<=[}*]))\bfrom\s*(?=['"])/gm;
  while ((m = staticFromRe.exec(masked)) !== null) {
    const quotePos = m.index + m[0].length;
    const lit = readStaticStringAt(code, masked, quotePos);
    if (lit) {
      specs.push({ specifier: lit.value, line: lineNumberAt(masked, quotePos), dynamic: false });
    }
  }

  // 3. Dynamic import('...') / import(('...')) / import(`...`) (with optional 2nd arg) and require(('...'))
  const dynRe = /(?:^|[^\w$.])(?:import|require)\s*\(/gm;
  while ((m = dynRe.exec(masked)) !== null) {
    const openCallParen = m.index + m[0].length - 1;
    let cur = skipWsOnly(masked, openCallParen + 1);
    let extraParens = 0;
    while (masked[cur] === '(') {
      extraParens++;
      cur = skipWsOnly(masked, cur + 1);
    }
    const lit = readStaticStringAt(code, masked, cur);
    if (!lit) continue;
    let afterPos = skipWsOnly(masked, lit.end);
    let matchedExtra = 0;
    while (matchedExtra < extraParens && masked[afterPos] === ')') {
      matchedExtra++;
      afterPos = skipWsOnly(masked, afterPos + 1);
    }
    if (matchedExtra !== extraParens) continue;
    const afterCh = masked[afterPos];
    if (afterCh === ')' || afterCh === ',') {
      specs.push({ specifier: lit.value, line: lineNumberAt(masked, cur), dynamic: true });
    }
  }

  return specs;
}

function skipWsBackwards(str, pos) {
  let i = pos;
  while (i >= 0 && /\s/.test(str[i])) i--;
  return i;
}

function findMatchingOpenDelimBackwards(masked, closePos, openChar, closeChar) {
  let depth = 0;
  for (let i = closePos; i >= 0; i--) {
    const ch = masked[i];
    if (ch === closeChar) depth++;
    else if (ch === openChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function isOptionalCallStart(masked, pos) {
  const p = skipWsOnly(masked, pos);
  if (masked[p] === '(') return p;
  if (masked[p] === '?' && masked[p + 1] === '.') {
    const afterOpt = skipWsOnly(masked, p + 2);
    if (masked[afterOpt] === '(') return afterOpt;
  }
  return -1;
}

function readIdentAt(str, pos) {
  const m = JS_IDENT_PREFIX_RE.exec(str.slice(pos));
  if (!m) return null;
  return { raw: m[1], decoded: decodeJsIdentifier(m[1]), start: pos, end: pos + m[1].length };
}

function readIdentEndingAt(str, endPos) {
  let i = endPos;
  while (i >= 0) {
    if (/[A-Za-z0-9_$]/.test(str[i])) {
      i--;
      continue;
    }
    if (str[i] === '}') {
      const open = str.lastIndexOf('{', i - 1);
      if (
        open >= 2 &&
        str[open - 1] === 'u' &&
        str[open - 2] === '\\' &&
        /^[0-9a-fA-F]+$/.test(str.slice(open + 1, i))
      ) {
        i = open - 3;
        continue;
      }
      break;
    }
    if (str[i] === '\\' && /^\\u[0-9a-fA-F]{4}/.test(str.slice(i, endPos + 1))) {
      i--;
      continue;
    }
    break;
  }
  const start = i + 1;
  if (start > endPos) return null;
  const raw = str.slice(start, endPos + 1);
  if (!JS_IDENT_FULL_RE.test(raw)) return null;
  return { raw, decoded: decodeJsIdentifier(raw), start, end: endPos + 1 };
}

function parseFromSpecifierAt(code, masked, pos) {
  const cur = skipWsOnly(masked, pos);
  if (masked.slice(cur, cur + 4) !== 'from') return null;
  const afterFrom = cur + 4;
  if (/[A-Za-z0-9_$\\]/.test(masked[afterFrom] || '')) return null;
  const quotePos = skipWsOnly(masked, afterFrom);
  if (masked[quotePos] !== '\'' && masked[quotePos] !== '"') return null;
  const lit = readStaticStringAt(code, masked, quotePos);
  if (!lit) return null;
  return { specifier: lit.value, line: lineNumberAt(masked, quotePos), end: lit.end };
}

function parseNamedClauseEntries(code, masked, openBrace, closeBrace) {
  const entries = [];
  const ranges = splitTopLevelArgRanges(masked, openBrace + 1, closeBrace);
  for (const r of ranges) {
    let s = skipWsOnly(masked, r.start);
    let e = r.end;
    while (e > s && /\s/.test(masked[e - 1])) e--;
    if (s >= e) continue;

    let imported = null;
    let cur = s;
    if (masked[s] === '\'' || masked[s] === '"') {
      const lit = readStaticStringAt(code, masked, s);
      if (!lit || lit.end > e) continue;
      imported = lit.value;
      cur = skipWsOnly(masked, lit.end);
    } else {
      const ident = readIdentAt(code, s);
      if (!ident || ident.end > e) continue;
      imported = ident.decoded;
      cur = skipWsOnly(masked, ident.end);
    }

    let local = imported;
    if (cur < e && masked.slice(cur, cur + 2) === 'as' && !/[A-Za-z0-9_$\\]/.test(masked[cur + 2] || '')) {
      const aliasPos = skipWsOnly(masked, cur + 2);
      if (masked[aliasPos] === '\'' || masked[aliasPos] === '"') {
        const aliasLit = readStaticStringAt(code, masked, aliasPos);
        if (aliasLit) local = aliasLit.value;
      } else {
        const aliasIdent = readIdentAt(code, aliasPos);
        if (aliasIdent) local = aliasIdent.decoded;
      }
    }

    entries.push({ imported, local, line: lineNumberAt(masked, s) });
  }
  return entries;
}

function extractStaticImportExportClauses(code, masked) {
  const results = [];
  const kwRe = /(?:^|[^\w$.\\])(import|export)(?=\s|\{|\*)/gm;
  let m;

  while ((m = kwRe.exec(masked)) !== null) {
    const kind = m[1];
    let cur = skipWsOnly(masked, m.index + m[0].length);

    if (kind === 'export') {
      if (masked[cur] !== '{') continue;
      const closeBrace = findMatchingDelim(masked, cur, '{', '}');
      if (closeBrace === -1) continue;
      const fromInfo = parseFromSpecifierAt(code, masked, closeBrace + 1);
      if (!fromInfo) continue;
      results.push({
        kind: 'export',
        specifier: fromInfo.specifier,
        line: fromInfo.line,
        defaultBinding: null,
        namespaceBinding: null,
        named: parseNamedClauseEntries(code, masked, cur, closeBrace),
      });
      continue;
    }

    // `import { ... } from '...'`
    if (masked[cur] === '{') {
      const closeBrace = findMatchingDelim(masked, cur, '{', '}');
      if (closeBrace === -1) continue;
      const fromInfo = parseFromSpecifierAt(code, masked, closeBrace + 1);
      if (!fromInfo) continue;
      results.push({
        kind: 'import',
        specifier: fromInfo.specifier,
        line: fromInfo.line,
        defaultBinding: null,
        namespaceBinding: null,
        named: parseNamedClauseEntries(code, masked, cur, closeBrace),
      });
      continue;
    }

    // `import * as ns from '...'`
    if (masked[cur] === '*') {
      cur = skipWsOnly(masked, cur + 1);
      if (masked.slice(cur, cur + 2) !== 'as' || /[A-Za-z0-9_$\\]/.test(masked[cur + 2] || '')) continue;
      const nsIdent = readIdentAt(code, skipWsOnly(masked, cur + 2));
      if (!nsIdent) continue;
      const fromInfo = parseFromSpecifierAt(code, masked, nsIdent.end);
      if (!fromInfo) continue;
      results.push({
        kind: 'import',
        specifier: fromInfo.specifier,
        line: fromInfo.line,
        defaultBinding: null,
        namespaceBinding: nsIdent.decoded,
        named: [],
      });
      continue;
    }

    // `import def from '...'`, `import def, { ... } from '...'`, `import def, * as ns from '...'`
    const defIdent = readIdentAt(code, cur);
    if (!defIdent) continue;
    cur = skipWsOnly(masked, defIdent.end);

    if (masked[cur] === ',') {
      cur = skipWsOnly(masked, cur + 1);
      if (masked[cur] === '{') {
        const closeBrace = findMatchingDelim(masked, cur, '{', '}');
        if (closeBrace === -1) continue;
        const fromInfo = parseFromSpecifierAt(code, masked, closeBrace + 1);
        if (!fromInfo) continue;
        results.push({
          kind: 'import',
          specifier: fromInfo.specifier,
          line: fromInfo.line,
          defaultBinding: defIdent.decoded,
          namespaceBinding: null,
          named: parseNamedClauseEntries(code, masked, cur, closeBrace),
        });
      } else if (masked[cur] === '*') {
        cur = skipWsOnly(masked, cur + 1);
        if (masked.slice(cur, cur + 2) !== 'as' || /[A-Za-z0-9_$\\]/.test(masked[cur + 2] || '')) continue;
        const nsIdent = readIdentAt(code, skipWsOnly(masked, cur + 2));
        if (!nsIdent) continue;
        const fromInfo = parseFromSpecifierAt(code, masked, nsIdent.end);
        if (!fromInfo) continue;
        results.push({
          kind: 'import',
          specifier: fromInfo.specifier,
          line: fromInfo.line,
          defaultBinding: defIdent.decoded,
          namespaceBinding: nsIdent.decoded,
          named: [],
        });
      }
      continue;
    }

    const fromInfo = parseFromSpecifierAt(code, masked, cur);
    if (!fromInfo) continue;
    results.push({
      kind: 'import',
      specifier: fromInfo.specifier,
      line: fromInfo.line,
      defaultBinding: defIdent.decoded,
      namespaceBinding: null,
      named: [],
    });
  }

  return results;
}

function extractStaticLibImports(code, masked) {
  return extractStaticImportExportClauses(code, masked).map((clause) => {
    const symbols = clause.named.map((n) => n.imported);
    if (clause.defaultBinding) symbols.push('default');
    return { specifier: clause.specifier, symbols, line: clause.line };
  });
}

const FORBIDDEN_INTERNAL_IMPORT_RE =
  /(?:^|\/)(?:packages\/core\/src|server\/src|admin-panel\/src|client\/src)(?:\/|$)/i;
const FORBIDDEN_NODE_MODULES_RE = /(?:^|\/)node_modules(?:\/|$)/i;
const FORBIDDEN_WORKSPACE_PKG_RE = /(?:^|\/)@sls(?:\/|$)/i;

const FORBIDDEN_OPTION_KEYS = new Set(['skip', 'todo', 'only']);
const TEST_RUNNER_EXPORTS = new Set(['test', 'it', 'describe', 'suite']);

function normalizeImportSpecifier(specifier) {
  let cleaned = specifier.split(/[?#]/, 1)[0];
  try {
    cleaned = decodeURIComponent(cleaned);
  } catch {
    // retain raw specifier when percent-encoding is malformed
  }
  return path.posix.normalize(cleaned.replace(/\\/g, '/'));
}

function checkImportPolicy(code, masked, filePath) {
  const errors = [];
  for (const { specifier, line } of extractImportSpecifiers(code, masked)) {
    const normalized = normalizeImportSpecifier(specifier);
    if (FORBIDDEN_INTERNAL_IMPORT_RE.test(normalized)) {
      errors.push(`${filePath}:${line}: forbidden internal source import "${specifier}" (opaque-box violation).`);
      continue;
    }
    if (FORBIDDEN_NODE_MODULES_RE.test(normalized) || FORBIDDEN_WORKSPACE_PKG_RE.test(normalized)) {
      errors.push(
        `${filePath}:${line}: forbidden node_modules or internal workspace package import "${specifier}" (zero-external-dependency & opaque-box violation).`,
      );
      continue;
    }
    const isNodeBuiltin = specifier.startsWith('node:');
    const isRelative = specifier.startsWith('./') || specifier.startsWith('../');
    const isAllowedSdk = isRelative && /(?:^|\/)sdk\/node\/dist(?:\/|$)/.test(normalized);
    if (!isNodeBuiltin && !isRelative && !isAllowedSdk) {
      errors.push(
        `${filePath}:${line}: forbidden third-party or non-relative import "${specifier}" (only node:*, relative ./ or ../, and relative sdk/node/dist allowed).`,
      );
    }
  }
  return errors;
}

function extractForbiddenOptionKey(code, masked, start, end) {
  let s = start;
  let e = end;
  while (s < e && /\s/.test(masked[s])) s++;
  while (e > s && /\s/.test(masked[e - 1])) e--;
  if (s >= e) return null;

  // Strip optional leading modifiers: `async`, `get`, `set`, `*`
  let cur = s;
  while (cur < e) {
    const rest = masked.slice(cur, e);
    const mod = /^(?:(async|get|set)(?=\s|['"`[*])|\*)/.exec(rest);
    if (!mod) break;
    const afterMod = skipWsOnly(masked, cur + mod[0].length);
    if (mod[1] && (afterMod >= e || masked[afterMod] === ':' || masked[afterMod] === '(' || masked[afterMod] === ',')) {
      break;
    }
    cur = afterMod;
  }

  // Case A: Computed property key `[ 'skip' ] : ...` / `[ `only` ]()` (with optional outer parens inside brackets)
  if (masked[cur] === '[') {
    const closeBracket = findMatchingDelim(masked, cur, '[', ']');
    if (closeBracket === -1 || closeBracket >= e) return null;
    let innerStart = skipWsOnly(masked, cur + 1);
    let innerEnd = closeBracket;
    while (innerEnd > innerStart && /\s/.test(masked[innerEnd - 1])) innerEnd--;
    while (masked[innerStart] === '(' && findMatchingDelim(masked, innerStart, '(', ')') === innerEnd - 1) {
      innerStart = skipWsOnly(masked, innerStart + 1);
      innerEnd--;
      while (innerEnd > innerStart && /\s/.test(masked[innerEnd - 1])) innerEnd--;
    }
    const lit = readStaticStringAt(code, masked, innerStart);
    if (!lit || skipWsOnly(masked, lit.end) !== innerEnd) return null;
    const afterBracket = skipWsOnly(masked, closeBracket + 1);
    if (afterBracket < e && (masked[afterBracket] === ':' || masked[afterBracket] === '(')) {
      return FORBIDDEN_OPTION_KEYS.has(lit.value) ? lit.value : null;
    }
    return null;
  }

  // Case B: Quoted literal key `'skip': true`, `"only": true`, `'\x73kip': true`, `get 'skip'() {}`
  if (masked[cur] === '\'' || masked[cur] === '"') {
    const lit = readStaticStringAt(code, masked, cur);
    if (!lit || lit.end > e) return null;
    const afterQuote = skipWsOnly(masked, lit.end);
    if (afterQuote < e && (masked[afterQuote] === ':' || masked[afterQuote] === '(')) {
      return FORBIDDEN_OPTION_KEYS.has(lit.value) ? lit.value : null;
    }
    return null;
  }

  // Case C: Unquoted identifier property / shorthand / method / getter / setter (with Unicode escape decoding)
  const ident = readIdentAt(code, cur);
  if (!ident || ident.end > e) return null;
  if (!FORBIDDEN_OPTION_KEYS.has(ident.decoded)) return null;
  const afterIdent = skipWsOnly(masked, ident.end);
  if (
    afterIdent >= e ||
    masked[afterIdent] === ':' ||
    masked[afterIdent] === '(' ||
    masked[afterIdent] === '='
  ) {
    return ident.decoded;
  }

  return null;
}

function unwrapBracketStaticString(code, masked, openBracket, closeBracket) {
  let innerStart = skipWsOnly(masked, openBracket + 1);
  let innerEnd = closeBracket;
  while (innerEnd > innerStart && /\s/.test(masked[innerEnd - 1])) innerEnd--;
  while (masked[innerStart] === '(' && findMatchingDelim(masked, innerStart, '(', ')') === innerEnd - 1) {
    innerStart = skipWsOnly(masked, innerStart + 1);
    innerEnd--;
    while (innerEnd > innerStart && /\s/.test(masked[innerEnd - 1])) innerEnd--;
  }
  const lit = readStaticStringAt(code, masked, innerStart);
  if (!lit || skipWsOnly(masked, lit.end) !== innerEnd) return null;
  return lit.value;
}

function checkDestructuringBlockForForbiddenKeys(code, masked, openBrace, closeBrace, filePath, contextMsg, errors) {
  const ranges = splitTopLevelArgRanges(masked, openBrace + 1, closeBrace);
  for (const r of ranges) {
    const badKey = extractForbiddenOptionKey(code, masked, r.start, r.end);
    if (badKey) {
      errors.push(`${filePath}:${lineNumberAt(masked, r.start)}: forbidden "${badKey}" ${contextMsg}.`);
    }
  }
}

function collectNodeTestAudit(code, masked, filePath) {
  const errors = [];
  const testRunnerBindings = new Set(TEST_RUNNER_EXPORTS);

  // 1. Static import / export clauses targeting 'node:test'
  for (const clause of extractStaticImportExportClauses(code, masked)) {
    if (clause.specifier !== 'node:test') continue;
    for (const entry of clause.named) {
      if (FORBIDDEN_OPTION_KEYS.has(entry.imported)) {
        errors.push(
          `${filePath}:${entry.line}: forbidden "${entry.imported}" ${clause.kind} from "node:test".`,
        );
      } else if (clause.kind === 'import' && TEST_RUNNER_EXPORTS.has(entry.imported)) {
        testRunnerBindings.add(entry.local);
      }
    }
    if (clause.kind === 'import') {
      if (clause.defaultBinding) testRunnerBindings.add(clause.defaultBinding);
      if (clause.namespaceBinding) testRunnerBindings.add(clause.namespaceBinding);
    }
  }

  // 2. Dynamic import('node:test') and require('node:test')
  const dynRe = /(?:^|[^\w$.\\])(?:import|require)\s*\(/gm;
  let dm;
  while ((dm = dynRe.exec(masked)) !== null) {
    const openCallParen = dm.index + dm[0].length - 1;
    let cur = skipWsOnly(masked, openCallParen + 1);
    let extraParens = 0;
    while (masked[cur] === '(') {
      extraParens++;
      cur = skipWsOnly(masked, cur + 1);
    }
    const lit = readStaticStringAt(code, masked, cur);
    if (!lit || lit.value !== 'node:test') continue;
    let afterPos = skipWsOnly(masked, lit.end);
    let matchedExtra = 0;
    while (matchedExtra < extraParens && masked[afterPos] === ')') {
      matchedExtra++;
      afterPos = skipWsOnly(masked, afterPos + 1);
    }
    if (matchedExtra !== extraParens) continue;
    if (masked[afterPos] !== ')' && masked[afterPos] !== ',') continue;
    const closeCallParen = findMatchingDelim(masked, openCallParen, '(', ')');
    if (closeCallParen === -1) continue;

    // Inspect LHS before `[await] import('node:test')` for destructuring `{ skip }` or binding `nt`
    const kwMatch = /(?:import|require)/.exec(dm[0]);
    const kwStart = dm.index + kwMatch.index;
    let p = skipWsBackwards(masked, kwStart - 1);
    let leadingParens = 0;
    while (p >= 0 && masked[p] === '(') {
      leadingParens++;
      p = skipWsBackwards(masked, p - 1);
    }
    if (p >= 4 && masked.slice(p - 4, p + 1) === 'await') {
      const beforeAwait = p - 5;
      if (beforeAwait < 0 || !/[A-Za-z0-9_$\\]/.test(masked[beforeAwait])) {
        p = skipWsBackwards(masked, beforeAwait);
        while (p >= 0 && masked[p] === '(') {
          leadingParens++;
          p = skipWsBackwards(masked, p - 1);
        }
      }
    }
    if (
      p >= 0 &&
      masked[p] === '=' &&
      masked[p + 1] !== '>' &&
      masked[p - 1] !== '=' &&
      masked[p - 1] !== '!' &&
      masked[p - 1] !== '<' &&
      masked[p - 1] !== '>'
    ) {
      const lhsEnd = skipWsBackwards(masked, p - 1);
      if (lhsEnd >= 0 && masked[lhsEnd] === '}') {
        const lhsOpen = findMatchingOpenDelimBackwards(masked, lhsEnd, '{', '}');
        if (lhsOpen !== -1) {
          checkDestructuringBlockForForbiddenKeys(
            code,
            masked,
            lhsOpen,
            lhsEnd,
            filePath,
            'destructured from dynamic import("node:test")',
            errors,
          );
        }
      } else if (lhsEnd >= 0) {
        const lhsIdent = readIdentEndingAt(code, lhsEnd);
        if (lhsIdent) {
          testRunnerBindings.add(lhsIdent.decoded);
        }
      }
    }

    // Inspect RHS immediately after `(await import('node:test'))` for `.skip`, `['skip']`, `.then(({ skip }) => ...)`
    let rhs = skipWsOnly(masked, closeCallParen + 1);
    let remParens = leadingParens;
    while (remParens > 0 && masked[rhs] === ')') {
      remParens--;
      rhs = skipWsOnly(masked, rhs + 1);
    }
    if (
      (masked[rhs] === '.' && masked[rhs + 1] !== '.') ||
      (masked[rhs] === '?' && masked[rhs + 1] === '.' && masked[skipWsOnly(masked, rhs + 2)] !== '[')
    ) {
      const propStart = skipWsOnly(masked, rhs + (masked[rhs] === '?' ? 2 : 1));
      const propIdent = readIdentAt(code, propStart);
      if (propIdent) {
        if (FORBIDDEN_OPTION_KEYS.has(propIdent.decoded)) {
          errors.push(
            `${filePath}:${lineNumberAt(masked, propStart)}: forbidden ".${propIdent.decoded}" access on dynamic import("node:test").`,
          );
        } else if (propIdent.decoded === 'then') {
          const thenOpen = isOptionalCallStart(masked, propIdent.end);
          if (thenOpen !== -1) {
            let paramPos = skipWsOnly(masked, thenOpen + 1);
            if (masked.slice(paramPos, paramPos + 5) === 'async' && !/[A-Za-z0-9_$\\]/.test(masked[paramPos + 5] || '')) {
              paramPos = skipWsOnly(masked, paramPos + 5);
            }
            if (masked.slice(paramPos, paramPos + 8) === 'function' && !/[A-Za-z0-9_$\\]/.test(masked[paramPos + 8] || '')) {
              paramPos = skipWsOnly(masked, paramPos + 8);
              const fnName = readIdentAt(code, paramPos);
              if (fnName) paramPos = skipWsOnly(masked, fnName.end);
            }
            if (masked[paramPos] === '(') {
              paramPos = skipWsOnly(masked, paramPos + 1);
            }
            if (masked[paramPos] === '{') {
              const closeDest = findMatchingDelim(masked, paramPos, '{', '}');
              if (closeDest !== -1) {
                checkDestructuringBlockForForbiddenKeys(
                  code,
                  masked,
                  paramPos,
                  closeDest,
                  filePath,
                  'destructured in import("node:test").then(...)',
                  errors,
                );
              }
            } else {
              const paramIdent = readIdentAt(code, paramPos);
              if (paramIdent) {
                testRunnerBindings.add(paramIdent.decoded);
              }
            }
          }
        }
      }
    } else if (
      masked[rhs] === '[' ||
      (masked[rhs] === '?' && masked[rhs + 1] === '.' && masked[skipWsOnly(masked, rhs + 2)] === '[')
    ) {
      const openBracket = masked[rhs] === '[' ? rhs : skipWsOnly(masked, rhs + 2);
      const closeBracket = findMatchingDelim(masked, openBracket, '[', ']');
      if (closeBracket !== -1) {
        const keyVal = unwrapBracketStaticString(code, masked, openBracket, closeBracket);
        if (keyVal && FORBIDDEN_OPTION_KEYS.has(keyVal)) {
          errors.push(
            `${filePath}:${lineNumberAt(masked, openBracket)}: forbidden bracket "${keyVal}" access on dynamic import("node:test").`,
          );
        }
      }
    }
  }

  // 3. Destructuring from any tracked node:test / runner binding: e.g. `const { skip } = nt;` or `const { only } = test;`
  const destRe = /\}\s*=(?![=>])/g;
  let dsm;
  while ((dsm = destRe.exec(masked)) !== null) {
    const eqPos = dsm.index + dsm[0].length - 1;
    const rhsStart = skipWsOnly(masked, eqPos + 1);
    const rhsIdent = readIdentAt(code, rhsStart);
    if (!rhsIdent || !testRunnerBindings.has(rhsIdent.decoded)) continue;
    const closeBrace = dsm.index;
    const openBrace = findMatchingOpenDelimBackwards(masked, closeBrace, '{', '}');
    if (openBrace === -1) continue;
    checkDestructuringBlockForForbiddenKeys(
      code,
      masked,
      openBrace,
      closeBrace,
      filePath,
      `destructured from "${rhsIdent.decoded}"`,
      errors,
    );
  }

  return { errors, testRunnerBindings };
}

function isRunnerReceiverAt(code, masked, identStart, identDecoded, testRunnerBindings) {
  if (!testRunnerBindings.has(identDecoded)) return false;
  const beforeIdent = skipWsBackwards(masked, identStart - 1);
  if (beforeIdent < 0 || masked[beforeIdent] !== '.') return true;
  if (beforeIdent > 0 && masked[beforeIdent - 1] === '.') return true; // spread `...`
  const dotStart = beforeIdent > 0 && masked[beforeIdent - 1] === '?' ? beforeIdent - 1 : beforeIdent;
  const ownerEnd = skipWsBackwards(masked, dotStart - 1);
  if (ownerEnd < 0) return false;
  const ownerIdent = readIdentEndingAt(code, ownerEnd);
  return Boolean(ownerIdent && testRunnerBindings.has(ownerIdent.decoded));
}

function checkCallArgOptions(code, masked, openParenPos, minArgs, filePath, errors) {
  const closeParenPos = findMatchingDelim(masked, openParenPos, '(', ')');
  if (closeParenPos === -1) return;

  const argRanges = splitTopLevelArgRanges(masked, openParenPos + 1, closeParenPos);
  if (argRanges.length < minArgs) return;

  for (const range of argRanges) {
    let s = range.start;
    let e = range.end;
    while (s < e && /\s/.test(masked[s])) s++;
    while (e > s && /\s/.test(masked[e - 1])) e--;
    while (masked[s] === '(' && findMatchingDelim(masked, s, '(', ')') === e - 1) {
      s++;
      e--;
      while (s < e && /\s/.test(masked[s])) s++;
      while (e > s && /\s/.test(masked[e - 1])) e--;
    }

    if (masked[s] !== '{' || findMatchingDelim(masked, s, '{', '}') !== e - 1) {
      continue;
    }

    const propRanges = splitTopLevelArgRanges(masked, s + 1, e - 1);
    for (const pr of propRanges) {
      const badKey = extractForbiddenOptionKey(code, masked, pr.start, pr.end);
      if (badKey) {
        errors.push(
          `${filePath}:${lineNumberAt(masked, pr.start)}: forbidden { ${badKey} } test/describe option.`,
        );
      }
    }
  }
}

function checkForbiddenTestOptions(code, masked, filePath, testRunnerBindings = TEST_RUNNER_EXPORTS) {
  const errors = [];

  // 1. Direct/aliased runner calls (`test(...)`, `test?.(...)`, `\u0074est(...)`, `describe?.(...)`)
  const directCallRe = new RegExp(`(?:^|[^\\w$.\\\\])(${JS_IDENT_SRC})\\s*(?:\\?\\.\\s*)?\\(`, 'gm');
  let match;
  while ((match = directCallRe.exec(masked)) !== null) {
    const callee = decodeJsIdentifier(match[1]);
    if (!testRunnerBindings.has(callee)) continue;
    const openParenPos = match.index + match[0].length - 1;
    checkCallArgOptions(code, masked, openParenPos, 1, filePath, errors);
  }

  // 2. Dot / optional-chain method calls (`t.test(...)`, `t.test?.(...)`, `t?.test?.(...)`, `nt.describe(...)`)
  const dotCallRe = new RegExp(`(?:\\?\\.|\\.)\\s*(${JS_IDENT_SRC})\\s*(?:\\?\\.\\s*)?\\(`, 'gm');
  while ((match = dotCallRe.exec(masked)) !== null) {
    const dotPos = match.index;
    if (masked[dotPos] === '.' && dotPos > 0 && masked[dotPos - 1] === '.') continue; // skip `...`
    const methodName = decodeJsIdentifier(match[1]);
    const ownerEnd = skipWsBackwards(masked, dotPos - 1);
    const ownerIdent = ownerEnd >= 0 ? readIdentEndingAt(code, ownerEnd) : null;
    const isRunnerOwner = Boolean(
      ownerIdent && isRunnerReceiverAt(code, masked, ownerIdent.start, ownerIdent.decoded, testRunnerBindings),
    );
    const isAllowedMethod =
      methodName === 'test' ||
      methodName === 'it' ||
      (isRunnerOwner && TEST_RUNNER_EXPORTS.has(methodName));
    if (!isAllowedMethod) continue;
    const openParenPos = match.index + match[0].length - 1;
    checkCallArgOptions(code, masked, openParenPos, isRunnerOwner ? 1 : 2, filePath, errors);
  }

  // 3. Bracket subtest calls (`t['test'](...)`, `t?.['test']?.(...)`, `t['\x74est'](...)`, `nt['describe'](...)`)
  const bracketCallRe = new RegExp(`(?:^|[^\\w$\\\\])(${JS_IDENT_SRC})\\s*(?:\\?\\.\\s*)?\\[`, 'gm');
  while ((match = bracketCallRe.exec(masked)) !== null) {
    const openBracket = match.index + match[0].length - 1;
    const closeBracket = findMatchingDelim(masked, openBracket, '[', ']');
    if (closeBracket === -1) continue;
    const openParenPos = isOptionalCallStart(masked, closeBracket + 1);
    if (openParenPos === -1) continue;
    const keyVal = unwrapBracketStaticString(code, masked, openBracket, closeBracket);
    if (!keyVal) continue;
    const recvIdentStart = match.index + match[0].indexOf(match[1]);
    const recvDecoded = decodeJsIdentifier(match[1]);
    const isRunnerOwner = isRunnerReceiverAt(code, masked, recvIdentStart, recvDecoded, testRunnerBindings);
    const isSubtestCall =
      keyVal === 'test' ||
      keyVal === 'it' ||
      (isRunnerOwner && TEST_RUNNER_EXPORTS.has(keyVal));
    if (!isSubtestCall) continue;
    checkCallArgOptions(code, masked, openParenPos, isRunnerOwner ? 1 : 2, filePath, errors);
  }

  return errors;
}

/**
 * Lint a test file source string for opaque-box compliance, zero-external-dep rules,
 * anti-cheat guarantees (no skip/todo/only, no empty bodies, no bare tautologies),
 * and standard test ID uniqueness.
 *
 * @param {string} source
 * @param {string} [filePath='unknown.test.mjs']
 * @returns {{
 *   ok: boolean,
 *   filePath: string,
 *   errors: string[],
 *   testIds: string[],
 *   tests: Array<{ name: string, id: string|null, tier: number|null, feature: string|null, line: number }>
 * }}
 */
export function lintTestFileSource(source, filePath = 'unknown.test.mjs') {
  const errors = [];
  const code = stripJsComments(source);
  const masked = stripJsComments(source, { maskStrings: true });
  const expectedTier = inferTierFromPath(filePath);

  // 1. Import policy: no internal src imports, no node_modules/@sls, no third-party npm packages
  errors.push(...checkImportPolicy(code, masked, filePath));

  // 2a. Forbid importing/exporting/destructured skip/todo/only from 'node:test' and collect runner aliases
  const nodeTestAudit = collectNodeTestAudit(code, masked, filePath);
  errors.push(...nodeTestAudit.errors);
  const { testRunnerBindings } = nodeTestAudit;

  // 2b. Dot & optional-chaining skip / todo / only constructs (with Unicode identifier escape decoding)
  const dotPropRe = new RegExp(`(?:\\?\\.|\\.)\\s*(${JS_IDENT_SRC})`, 'gm');
  let dm;
  while ((dm = dotPropRe.exec(masked)) !== null) {
    const dotPos = dm.index;
    if (masked[dotPos] === '.' && dotPos > 0 && masked[dotPos - 1] === '.') continue; // skip `...` spread
    const prop = decodeJsIdentifier(dm[1]);
    if (!FORBIDDEN_OPTION_KEYS.has(prop)) continue;

    const prevEnd = skipWsBackwards(masked, dotPos - 1);
    const prevIdent = prevEnd >= 0 ? readIdentEndingAt(code, prevEnd) : null;
    if (prevIdent && isRunnerReceiverAt(code, masked, prevIdent.start, prevIdent.decoded, testRunnerBindings)) {
      const snippet = code.slice(prevIdent.start, dm.index + dm[0].length).trim();
      errors.push(
        `${filePath}:${lineNumberAt(masked, prevIdent.start)}: forbidden test/it/describe skip/todo/only call (${snippet}).`,
      );
      continue;
    }

    if ((prop === 'skip' || prop === 'todo') && isOptionalCallStart(masked, dm.index + dm[0].length) !== -1) {
      const snippet = code.slice(dotPos, dm.index + dm[0].length).trim();
      errors.push(
        `${filePath}:${lineNumberAt(masked, dotPos)}: forbidden context .skip() or .todo() call (${snippet}).`,
      );
    }
  }

  // 2c. Bracket-notation skip/todo/only on runner bindings and context `receiver['skip']()` / `receiver['skip']?.()`
  const bracketRe = new RegExp(`(?:^|[^\\w$\\\\])(${JS_IDENT_SRC})\\s*(?:\\?\\.\\s*)?\\[`, 'gm');
  let bm;
  while ((bm = bracketRe.exec(masked)) !== null) {
    const openBracket = bm.index + bm[0].length - 1;
    const closeBracket = findMatchingDelim(masked, openBracket, '[', ']');
    if (closeBracket === -1) continue;
    const keyVal = unwrapBracketStaticString(code, masked, openBracket, closeBracket);
    if (!keyVal) continue;

    const recvStart = bm.index + bm[0].indexOf(bm[1]);
    const recvDecoded = decodeJsIdentifier(bm[1]);
    const isTestRunner = isRunnerReceiverAt(code, masked, recvStart, recvDecoded, testRunnerBindings);

    if (isTestRunner) {
      if (FORBIDDEN_OPTION_KEYS.has(keyVal)) {
        errors.push(
          `${filePath}:${lineNumberAt(masked, openBracket)}: forbidden bracket-notation skip/todo/only call (${code.slice(recvStart, closeBracket + 1).trim()}).`,
        );
      }
    } else if (keyVal === 'skip' || keyVal === 'todo') {
      if (isOptionalCallStart(masked, closeBracket + 1) !== -1) {
        errors.push(
          `${filePath}:${lineNumberAt(masked, openBracket)}: forbidden context bracket .${keyVal}() call (${code.slice(recvStart, closeBracket + 1).trim()}).`,
        );
      }
    }
  }

  errors.push(...checkForbiddenTestOptions(code, masked, filePath, testRunnerBindings));

  // 3. Bare tautology assertions (checked on string-masked code)
  const tautologyPatterns = [
    {
      re: /\bassert\s*\(\s*true\s*(?:,|\))/g,
      msg: 'forbidden bare tautology assert(true)',
    },
    {
      re: /\bassert\.ok\s*\(\s*true\s*(?:,|\))/g,
      msg: 'forbidden bare tautology assert.ok(true)',
    },
    {
      re: /\bassert\.(?:strictEqual|equal|deepStrictEqual|deepEqual)\s*\(\s*(true|false|null|\d+)\s*,\s*\1\s*(?:,|\))/g,
      msg: 'forbidden bare tautology assertion comparing identical literals',
    },
    {
      re: /\bassert\.not(?:Strict)?Equal\s*\(\s*(?:true\s*,\s*false|false\s*,\s*true)\s*(?:,|\))/g,
      msg: 'forbidden bare tautology assert.notEqual(true, false)',
    },
  ];
  for (const { re, msg } of tautologyPatterns) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(masked)) !== null) {
      errors.push(`${filePath}:${lineNumberAt(masked, m.index)}: ${msg}.`);
    }
  }

  // 4. Test bodies & standard IDs
  const extracted = extractTestsDetailed(code, masked);
  const seenIds = new Set();
  const testIds = [];
  const tests = [];

  for (const entry of extracted) {
    if (isEmptyOrTrivialCallback(entry.maskedCallbackText)) {
      errors.push(`${filePath}:${entry.line}: empty or trivial test() body for "${entry.name}".`);
    }

    if (entry.parsedId) {
      const { id, tier, feature } = entry.parsedId;
      if (expectedTier !== null && tier !== expectedTier) {
        errors.push(
          `${filePath}:${entry.line}: test ID "${id}" belongs to tier ${tier}, expected tier ${expectedTier}.`,
        );
      }
      if (seenIds.has(id)) {
        errors.push(`${filePath}:${entry.line}: duplicate test ID "${id}" within file.`);
      } else {
        seenIds.add(id);
      }
      testIds.push(id);
      tests.push({ name: entry.name, id, tier, feature, line: entry.line });
    } else {
      if (expectedTier !== null) {
        errors.push(
          `${filePath}:${entry.line}: test "${entry.name}" is missing a valid standard Tier ${expectedTier} ID prefix.`,
        );
      }
      tests.push({ name: entry.name, id: null, tier: expectedTier, feature: null, line: entry.line });
    }
  }

  return {
    ok: errors.length === 0,
    filePath,
    errors,
    testIds,
    tests,
  };
}

function walkFiles(dir, predicate, acc = []) {
  if (!existsSync(dir)) return acc;
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, acc);
    } else if (predicate(full, entry.name)) {
      acc.push(full);
    }
  }
  return acc;
}

/**
 * Discover `.test.mjs` files per tier (`1..4`).
 *
 * @param {string} [rootDir=DEFAULT_E2E_ROOT]
 * @returns {Record<1|2|3|4, string[]>}
 */
export function discoverTierFiles(rootDir = DEFAULT_E2E_ROOT) {
  return {
    1: walkFiles(path.join(rootDir, 'tier1'), (_, name) => name.endsWith('.test.mjs')),
    2: walkFiles(path.join(rootDir, 'tier2'), (_, name) => name.endsWith('.test.mjs')),
    3: walkFiles(path.join(rootDir, 'tier3'), (_, name) => name.endsWith('.test.mjs')),
    4: walkFiles(path.join(rootDir, 'tier4'), (_, name) => name.endsWith('.test.mjs')),
  };
}

function getSelectedTiers(tier) {
  const normalized = String(tier || 'all').toLowerCase();
  if (normalized === 'harness') return [];
  if (normalized === 'all') return [1, 2, 3, 4];
  if (['1', '2', '3', '4'].includes(normalized)) return [Number(normalized)];
  throw new Error(`Invalid --tier "${tier}". Expected one of: harness, 1, 2, 3, 4, all.`);
}

async function runHarnessUnitSelfTests(libModules, rootDir = DEFAULT_E2E_ROOT) {
  const {
    'env.mjs': envMod,
    'server.mjs': serverMod,
    'crypto.mjs': cryptoMod,
    'http.mjs': httpMod,
    'tls-client.mjs': tlsMod,
    'webhook-receiver.mjs': whMod,
    'cli-runner.mjs': cliMod,
  } = libModules;

  const passed = [];
  const runCase = async (name, fn) => {
    await fn();
    passed.push(name);
  };

  // --- 1. env.mjs ---
  await runCase('env: REPO_ROOT, uid, uniquePrefix (Crockford-safe), makeFingerprint, makeComponents, getTestEnv, sleep', async () => {
    assert.ok(path.isAbsolute(envMod.REPO_ROOT));
    assert.ok(existsSync(envMod.REPO_ROOT));
    if (path.resolve(rootDir) === DEFAULT_E2E_ROOT) {
      assert.ok(existsSync(path.join(envMod.REPO_ROOT, 'TEST_INFRA.md')));
    }

    const uids = new Set();
    for (let i = 0; i < 200; i++) {
      const id = envMod.uid('Self Check');
      assert.match(id, /^[a-z0-9_-]+$/);
      uids.add(id);
    }
    assert.strictEqual(uids.size, 200);

    const prefixes = new Set();
    for (let i = 0; i < 200; i++) {
      const p = envMod.uniquePrefix();
      assert.match(p, /^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$/);
      assert.doesNotMatch(p, /[01ILOU]/);
      prefixes.add(p);
    }
    assert.strictEqual(prefixes.size, 200);

    const fp1 = envMod.makeFingerprint('seed-alpha');
    const fp2 = envMod.makeFingerprint('seed-alpha');
    const fpRand = envMod.makeFingerprint();
    assert.match(fp1, /^[0-9a-f]{64}$/);
    assert.strictEqual(fp1, fp2);
    assert.match(fpRand, /^[0-9a-f]{64}$/);
    assert.notStrictEqual(fp1, fpRand);

    const c1 = envMod.makeComponents('machine-1');
    const c2 = envMod.makeComponents('machine-1');
    assert.deepStrictEqual(c1, c2);
    assert.deepStrictEqual(
      c1.map((x) => x.type),
      ['cpu_id', 'motherboard', 'disk', 'os_machine_id', 'mac'],
    );
    for (const comp of c1) assert.match(comp.hash, /^[0-9a-f]{64}$/);
    const customHash = envMod.makeFingerprint('custom-mac');
    const c3 = envMod.makeComponents('machine-1', { mac: customHash, cpu_id: 'swapped-cpu' });
    assert.strictEqual(c3[4].hash, customHash);
    assert.notStrictEqual(c3[0].hash, c1[0].hash);
    assert.strictEqual(c3[1].hash, c1[1].hash);

    // getTestEnv round-trip using a temporary file (restores E2E_ENV_FILE cleanly)
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-selfcheck-env-'));
    const prevEnvFile = process.env.E2E_ENV_FILE;
    try {
      const envFile = path.join(tmpDir, 'e2e-env.json');
      const sampleEnv = {
        baseUrl: 'http://127.0.0.1:41000',
        httpHost: '127.0.0.1',
        httpPort: 41000,
        tlsHost: '127.0.0.1',
        tlsPort: 41001,
        certPath: path.join(tmpDir, 'server.crt'),
        keyPath: path.join(tmpDir, 'server.key'),
        spkiSha256: 'a'.repeat(64),
        dbPath: path.join(tmpDir, 'license.db'),
        vaultDir: path.join(tmpDir, 'vault'),
        tempDir: tmpDir,
        metricsToken: 'b'.repeat(64),
        masterKek: 'c'.repeat(64),
        keyPepper: 'd'.repeat(64),
        tokenPepper: 'e'.repeat(64),
        webhookAllowPort: 41002,
        admin: { username: 'admin', email: 'admin@localhost', password: 'Strong!Password123' },
      };
      await writeFile(envFile, JSON.stringify(sampleEnv), { mode: 0o600 });
      process.env.E2E_ENV_FILE = envFile;
      const loaded = envMod.getTestEnv(true);
      assert.deepStrictEqual(loaded, sampleEnv);
    } finally {
      if (prevEnvFile === undefined) delete process.env.E2E_ENV_FILE;
      else process.env.E2E_ENV_FILE = prevEnvFile;
      await rm(tmpDir, { recursive: true, force: true });
    }

    const t0 = Date.now();
    await envMod.sleep(15);
    assert.ok(Date.now() - t0 >= 10);
  });

  // --- 2. crypto.mjs ---
  await runCase('crypto: Ed25519 HTTP signing, Digest, 204 empty hash, non-canonical S+L, RFC 7638, RFC 9421, constant-time UTF-8', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubJwk = publicKey.export({ format: 'jwk' });
    const expectedThumb = createHash('sha256')
      .update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: pubJwk.x }), 'utf8')
      .digest('base64url');
    const kid = cryptoMod.computeJwkThumbprint({ ...pubJwk, use: 'sig', alg: 'EdDSA', status: 'active' });
    assert.strictEqual(kid, expectedThumb);
    assert.strictEqual(kid.length, 43);

    const jwks = {
      keys: [{ kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA', kid, x: pubJwk.x, status: 'active' }],
    };

    const rawBody = Buffer.from(JSON.stringify({ success: true, valid: true, code: 'VALID' }), 'utf8');
    const nonce = cryptoMod.randomNonce(24);
    assert.strictEqual(nonce.length, 32);
    const nowMs = Date.now();
    const dateStr = new Date(nowMs).toUTCString();
    const digest = `sha-256=${createHash('sha256').update(rawBody).digest('base64')}`;
    const canonical = cryptoMod.buildCanonicalSigningString({
      method: 'POST',
      pathAndQuery: '/api/v1/client/validate?mode=test',
      host: '127.0.0.1:41234',
      date: dateStr,
      serverTime: String(nowMs),
      responseNonce: nonce,
      digest,
    });
    assert.ok(!canonical.endsWith('\n'));
    const sigBuf = sign(null, Buffer.from(canonical, 'utf8'), privateKey);
    const sigHeader = `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigBuf.toString('base64')}"`;

    const headers = new Headers({
      date: dateStr,
      'x-server-time': String(nowMs),
      'x-response-nonce': nonce,
      digest,
      'x-license-signature': sigHeader,
    });

    const verified = cryptoMod.verifySignedResponse({
      method: 'POST',
      pathAndQuery: '/api/v1/client/validate?mode=test',
      host: '127.0.0.1:41234',
      status: 200,
      headers,
      rawBody,
      expectedNonce: nonce,
      jwks,
      nowMs,
    });
    assert.strictEqual(verified.kid, kid);
    assert.strictEqual(verified.serverTime, nowMs);
    assert.strictEqual(verified.canonicalString, canonical);
    assert.strictEqual(verified.signatureBytes.length, 64);

    // Mixed-case Map<string, string> headers MUST work case-insensitively (and normalize arrays)
    const mapHeaders = new Map([
      ['Date', dateStr],
      ['X-Server-Time', [String(nowMs)]],
      ['X-Response-Nonce', nonce],
      ['Digest', digest],
      ['X-License-Signature', sigHeader],
    ]);
    const verifiedMap = cryptoMod.verifySignedResponse({
      method: 'POST',
      pathAndQuery: '/api/v1/client/validate?mode=test',
      host: '127.0.0.1:41234',
      status: 200,
      headers: mapHeaders,
      rawBody,
      expectedNonce: nonce,
      jwks,
      nowMs,
    });
    assert.strictEqual(verifiedMap.kid, kid);

    // Fail-closed clock-skew validation on NaN / negative / non-finite bounds
    for (const badOpts of [
      { allowSkewMs: Number.NaN, nowMs },
      { allowSkewMs: -1, nowMs },
      { allowSkewMs: 300_000, nowMs: Number.NaN },
      { allowSkewMs: 300_000, nowMs: Number.POSITIVE_INFINITY },
    ]) {
      assert.throws(
        () =>
          cryptoMod.verifySignedResponse({
            method: 'POST',
            pathAndQuery: '/api/v1/client/validate?mode=test',
            host: '127.0.0.1:41234',
            status: 200,
            headers,
            rawBody,
            expectedNonce: nonce,
            jwks,
            ...badOpts,
          }),
        RangeError,
      );
    }

    // Altered body fails Digest
    assert.throws(
      () =>
        cryptoMod.verifySignedResponse({
          method: 'POST',
          pathAndQuery: '/api/v1/client/validate?mode=test',
          host: '127.0.0.1:41234',
          status: 200,
          headers,
          rawBody: Buffer.from('{"tampered":true}', 'utf8'),
          expectedNonce: nonce,
          jwks,
          nowMs,
        }),
      /Digest header mismatch/,
    );

    // Altered host fails Ed25519 signature
    assert.throws(
      () =>
        cryptoMod.verifySignedResponse({
          method: 'POST',
          pathAndQuery: '/api/v1/client/validate?mode=test',
          host: 'evil.example:41234',
          status: 200,
          headers,
          rawBody,
          expectedNonce: nonce,
          jwks,
          nowMs,
        }),
      /Ed25519 signature verification failed/,
    );

    // Non-canonical Ed25519 S + L (CVE-2026-33895) MUST fail
    const sigCopyBefore = Buffer.from(sigBuf);
    const nonCanonSig = cryptoMod.makeNonCanonicalEd25519Signature(sigBuf);
    assert.deepStrictEqual(sigBuf, sigCopyBefore, 'input signature must not be mutated');
    assert.deepStrictEqual(nonCanonSig.subarray(0, 32), sigBuf.subarray(0, 32), 'R must remain unchanged');
    assert.strictEqual(verify(null, Buffer.from(canonical, 'utf8'), publicKey, nonCanonSig), false);
    const nonCanonHeaders = new Headers(headers);
    nonCanonHeaders.set(
      'x-license-signature',
      `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${nonCanonSig.toString('base64')}"`,
    );
    assert.throws(
      () =>
        cryptoMod.verifySignedResponse({
          method: 'POST',
          pathAndQuery: '/api/v1/client/validate?mode=test',
          host: '127.0.0.1:41234',
          status: 200,
          headers: nonCanonHeaders,
          rawBody,
          expectedNonce: nonce,
          jwks,
          nowMs,
        }),
      /Ed25519 signature verification failed/,
    );
    assert.throws(() => cryptoMod.makeNonCanonicalEd25519Signature(Buffer.alloc(63)), RangeError);
    assert.throws(() => cryptoMod.makeNonCanonicalEd25519Signature(Buffer.alloc(64, 0xff)), RangeError);

    // Algorithm confusion rejected
    const algNoneHeaders = new Headers(headers);
    algNoneHeaders.set(
      'x-license-signature',
      `keyid="${kid}", algorithm="none", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigBuf.toString('base64')}"`,
    );
    assert.throws(
      () =>
        cryptoMod.verifySignedResponse({
          method: 'POST',
          pathAndQuery: '/api/v1/client/validate?mode=test',
          host: '127.0.0.1:41234',
          status: 200,
          headers: algNoneHeaders,
          rawBody,
          expectedNonce: nonce,
          jwks,
          nowMs,
        }),
      /Unsupported signature algorithm/,
    );

    // 204 No Content empty body hash
    const emptyDigest = 'sha-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
    const canon204 = cryptoMod.buildCanonicalSigningString({
      method: 'DELETE',
      pathAndQuery: '/api/v1/client/leases/release',
      host: '127.0.0.1:41234',
      date: dateStr,
      serverTime: String(nowMs),
      responseNonce: nonce,
      digest: emptyDigest,
    });
    const sig204 = sign(null, Buffer.from(canon204, 'utf8'), privateKey);
    const v204 = cryptoMod.verifySignedResponse({
      method: 'DELETE',
      pathAndQuery: '/api/v1/client/leases/release',
      host: '127.0.0.1:41234',
      status: 204,
      headers: {
        date: dateStr,
        'x-server-time': String(nowMs),
        'x-response-nonce': nonce,
        digest: emptyDigest,
        'x-license-signature': `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sig204.toString('base64')}"`,
      },
      rawBody: Buffer.alloc(0),
      expectedNonce: nonce,
      jwks,
      nowMs,
    });
    assert.strictEqual(v204.kid, kid);

    // parseLicenseSignatureHeader strict rejection cases
    assert.throws(() => cryptoMod.parseLicenseSignatureHeader('keyid="a", keyid="b", algorithm="ed25519", headers="x", signature="y"'), /Duplicate/);
    assert.throws(() => cryptoMod.parseLicenseSignatureHeader('keyid="a" trailing'), /Malformed/);
    assert.throws(() => cryptoMod.parseLicenseSignatureHeader('keyid=unquoted, algorithm="ed25519"'), /Malformed/);

    // RFC 9421 header validation (arbitrary label & param order)
    const rfc9421Ok = cryptoMod.verifyRfc9421Headers({
      'signature-input': `custom_sig=("@status" "date" "x-server-time" "digest");nonce="${nonce}";alg="ed25519";created=${Math.floor(nowMs / 1000)};keyid="${kid}"`,
      signature: `custom_sig=:${sigBuf.toString('base64')}:`,
    });
    assert.strictEqual(rfc9421Ok.label, 'custom_sig');
    assert.strictEqual(rfc9421Ok.signatureBytes.length, 64);
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': `sig1=("@status");alg="ed25519";created=1700000000;keyid="${kid}"`,
          signature: `sig2=:${sigBuf.toString('base64')}:`,
        }),
      /no matching entry/,
    );
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': `sig1=("@status");alg="hs256";created=1700000000;keyid="${kid}"`,
          signature: `sig1=:${sigBuf.toString('base64')}:`,
        }),
      /alg="ed25519"/,
    );
    // Mixed-case Map headers in verifyRfc9421Headers
    const rfcMapOk = cryptoMod.verifyRfc9421Headers(
      new Map([
        ['Signature-Input', `sig9=("@status");alg="ed25519";created=${Math.floor(nowMs / 1000)};keyid="${kid}"`],
        ['Signature', `sig9=:${sigBuf.toString('base64')}:`],
      ]),
    );
    assert.strictEqual(rfcMapOk.label, 'sig9');
    // RFC 9421 §2.3 strict type checks: reject bare Tokens for alg/keyid/nonce and Decimal .0 for created
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': `sig1=("@status");alg=ed25519;created=1796793600;keyid="${kid}"`,
          signature: `sig1=:${sigBuf.toString('base64')}:`,
        }),
      /alg="ed25519"/,
    );
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': 'sig1=("@status");alg="ed25519";created=1796793600;keyid=mykid',
          signature: `sig1=:${sigBuf.toString('base64')}:`,
        }),
      /keyid/,
    );
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': `sig1=("@status");alg="ed25519";created=1796793600;keyid="${kid}";nonce=mynonce`,
          signature: `sig1=:${sigBuf.toString('base64')}:`,
        }),
      /nonce/,
    );
    assert.throws(
      () =>
        cryptoMod.verifyRfc9421Headers({
          'signature-input': `sig1=("@status");alg="ed25519";created=1796793600.0;keyid="${kid}"`,
          signature: `sig1=:${sigBuf.toString('base64')}:`,
        }),
      /created/,
    );

    // Multi-byte UTF-8 constantTimeEqual (ZERO RangeError!)
    assert.strictEqual(cryptoMod.constantTimeEqual('é', 'aa'), false);
    assert.strictEqual(cryptoMod.constantTimeEqual('🔐', 'abcd'), false);
    assert.strictEqual(cryptoMod.constantTimeEqual('türkçe-şğü', 'türkçe-şğü'), true);
    assert.strictEqual(cryptoMod.constantTimeEqual('a', 'ab'), false);
  });

  await runCase('crypto: Standard Webhooks vector, RFC 6238 TOTP vector, Crockford key helpers, offline .lic PEM, canonicalJson, TLS X25519+chunk', async () => {
    // Standard Webhooks official vector
    const whRes = cryptoMod.verifyStandardWebhook({
      secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
      id: 'msg_p5jXN8AQM9LWM0D4loKWxJek',
      timestamp: '1614265330',
      signatureHeader: 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
      rawBody: '{"test": 2432232314}',
      toleranceSec: 300,
      nowMs: 1614265330 * 1000,
    });
    assert.strictEqual(whRes.valid, true);
    assert.strictEqual(whRes.matchedCount, 1);
    assert.deepStrictEqual(whRes.signatures, ['v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=']);

    // Dual-secret rotation + non-short-circuiting count + tampered & expired rejection
    const oldSecret = `whsec_${randomBytes(32).toString('base64')}`;
    const newSecret = `whsec_${randomBytes(32).toString('base64')}`;
    const msgId = 'msg_rotation_test';
    const msgTs = '1796793300';
    const msgBody = '{"event":"license.revoked"}';
    const macOld = createHmac('sha256', Buffer.from(oldSecret.slice(6), 'base64'))
      .update(`${msgId}.${msgTs}.${msgBody}`)
      .digest('base64');
    const macNew = createHmac('sha256', Buffer.from(newSecret.slice(6), 'base64'))
      .update(`${msgId}.${msgTs}.${msgBody}`)
      .digest('base64');
    const dualHeader = `v1,${macNew} v1,${macOld}`;

    const rotOld = cryptoMod.verifyStandardWebhook({
      secret: oldSecret,
      id: msgId,
      timestamp: msgTs,
      signatureHeader: dualHeader,
      rawBody: msgBody,
      nowMs: Number(msgTs) * 1000,
    });
    assert.strictEqual(rotOld.valid, true);
    assert.strictEqual(rotOld.matchedCount, 1);
    assert.strictEqual(rotOld.signatures.length, 2);

    const dupMatches = cryptoMod.verifyStandardWebhook({
      secret: newSecret,
      id: msgId,
      timestamp: msgTs,
      signatureHeader: `v1,${macNew} v1,${macNew}`,
      rawBody: msgBody,
      nowMs: Number(msgTs) * 1000,
    });
    assert.strictEqual(dupMatches.matchedCount, 2);

    const whTampered = cryptoMod.verifyStandardWebhook({
      secret: newSecret,
      id: msgId,
      timestamp: msgTs,
      signatureHeader: dualHeader,
      rawBody: '{"event":"license.tampered"}',
      nowMs: Number(msgTs) * 1000,
    });
    assert.strictEqual(whTampered.valid, false);
    assert.strictEqual(whTampered.matchedCount, 0);

    const whExpired = cryptoMod.verifyStandardWebhook({
      secret: newSecret,
      id: msgId,
      timestamp: msgTs,
      signatureHeader: dualHeader,
      rawBody: msgBody,
      toleranceSec: 300,
      nowMs: (Number(msgTs) + 301) * 1000,
    });
    assert.strictEqual(whExpired.valid, false);

    // RFC 6238 TOTP Appendix B test vector (SHA-1, T = 59s)
    const totpSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    assert.strictEqual(cryptoMod.generateTotp(totpSecret, 59_000, 30, 6), '287082');
    assert.strictEqual(cryptoMod.generateTotp(totpSecret, 59_000, 30, 8), '94287082');
    const otpParsed = cryptoMod.parseOtpauthUri(
      `otpauth://totp/SecureLicense:admin%40localhost?secret=${totpSecret}&issuer=SecureLicense&digits=6&period=30`,
    );
    assert.deepStrictEqual(otpParsed, {
      secret: totpSecret,
      issuer: 'SecureLicense',
      account: 'admin@localhost',
    });

    // Crockford mutateKeyTypo & normalizeVariantKey
    const sampleKey = 'E2A9-01K4M-7X8QP-3N6VT-5R2YW-8H';
    const typo = cryptoMod.mutateKeyTypo(sampleKey);
    assert.notStrictEqual(typo, sampleKey);
    assert.strictEqual(typo, 'E2A9-11K4M-7X8QP-3N6VT-5R2YW-8H');
    const sampleKey5 = 'E2A9-Z1K4M-7X8QP-3N6VT-5R2YW-ABCDE-8H';
    assert.strictEqual(cryptoMod.mutateKeyTypo(sampleKey5), 'E2A9-01K4M-7X8QP-3N6VT-5R2YW-ABCDE-8H');
    const variant = cryptoMod.normalizeVariantKey('E201-01K4M-7X8QP-8H');
    assert.strictEqual(variant, 'e201olk4m7x8qp8h');

    // Offline .lic PEM (aes-256-gcm+ed25519 license + machine + cross-domain + wrong HWID + base64+ed25519)
    const { publicKey: licPub, privateKey: licPriv } = generateKeyPairSync('ed25519');
    const licJwk = licPub.export({ format: 'jwk' });
    const licKid = cryptoMod.computeJwkThumbprint(licJwk);
    const licJwks = { keys: [{ kty: 'OKP', crv: 'Ed25519', kid: licKid, x: licJwk.x, status: 'active' }] };

    const buildOfflinePem = ({ domain, alg, payloadObj, keyForEnc, fp, headerLabel = 'LICENSE CERTIFICATE' }) => {
      let enc;
      if (alg === 'base64+ed25519') {
        enc = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64');
      } else {
        const keyParts = keyForEnc.trim().toUpperCase().split('-').filter(Boolean);
        const canonKey =
          keyParts.length >= 3
            ? [keyParts[0], ...keyParts.slice(1).map((s) => s.replace(/[IL]/g, '1').replace(/O/g, '0'))].join('-')
            : keyForEnc.trim().toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
        const ikm = Buffer.from(fp ? `${canonKey}:${fp}` : canonKey, 'utf8');
        const aesKey = Buffer.from(
          hkdfSync('sha256', ikm, Buffer.from(licKid, 'utf8'), Buffer.from(`sls-${domain}-cert-v1`, 'utf8'), 32),
        );
        const iv = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', aesKey, iv);
        cipher.setAAD(Buffer.from(`${domain}/${licKid}/${alg}`, 'utf8'));
        const ct = Buffer.concat([cipher.update(JSON.stringify(payloadObj), 'utf8'), cipher.final()]);
        const tag = cipher.getAuthTag();
        enc = `${ct.toString('base64')}.${iv.toString('base64')}.${tag.toString('base64')}`;
      }
      const sig = sign(null, Buffer.from(`${domain}/${licKid}/${enc}`, 'utf8'), licPriv).toString('base64');
      const bodyB64 = Buffer.from(JSON.stringify({ alg, kid: licKid, enc, sig }), 'utf8').toString('base64');
      return `-----BEGIN ${headerLabel}-----\n${bodyB64}\n-----END ${headerLabel}-----\n`;
    };

    const licPayload = { schema: 1, type: 'license', license_id: 'lic_123' };
    const licPem = buildOfflinePem({
      domain: 'license',
      alg: 'aes-256-gcm+ed25519',
      payloadObj: licPayload,
      keyForEnc: sampleKey,
    });
    assert.deepStrictEqual(
      cryptoMod.verifyAndDecryptOfflineCert({
        pemText: licPem,
        domain: 'license',
        jwks: licJwks,
        licenseKey: sampleKey,
      }),
      licPayload,
    );
    // Cross-domain substitution MUST fail
    assert.throws(
      () =>
        cryptoMod.verifyAndDecryptOfflineCert({
          pemText: licPem,
          domain: 'machine',
          jwks: licJwks,
          licenseKey: sampleKey,
          fingerprint: 'a'.repeat(64),
        }),
      /Ed25519 signature invalid/,
    );

    const fpGood = envMod.makeFingerprint('machine-ok');
    const fpBad = envMod.makeFingerprint('machine-wrong');
    const machPayload = { schema: 1, type: 'machine', machine_fingerprint: fpGood };
    const machPem = buildOfflinePem({
      domain: 'machine',
      alg: 'aes-256-gcm+ed25519',
      payloadObj: machPayload,
      keyForEnc: sampleKey,
      fp: fpGood,
      headerLabel: 'MACHINE CERTIFICATE',
    });
    assert.deepStrictEqual(
      cryptoMod.verifyAndDecryptOfflineCert({
        pemText: machPem,
        domain: 'machine',
        jwks: licJwks,
        licenseKey: sampleKey,
        fingerprint: fpGood,
      }),
      machPayload,
    );
    assert.throws(() =>
      cryptoMod.verifyAndDecryptOfflineCert({
        pemText: machPem,
        domain: 'machine',
        jwks: licJwks,
        licenseKey: sampleKey,
        fingerprint: fpBad,
      }),
    );

    const plainPem = buildOfflinePem({
      domain: 'borrow',
      alg: 'base64+ed25519',
      payloadObj: { schema: 1, type: 'borrow', refresh_seq: 2 },
      headerLabel: 'BORROW CERTIFICATE',
    });
    assert.deepStrictEqual(
      cryptoMod.verifyAndDecryptOfflineCert({
        pemText: plainPem,
        domain: 'borrow',
        jwks: licJwks,
      }),
      { schema: 1, type: 'borrow', refresh_seq: 2 },
    );
    assert.throws(
      () => cryptoMod.parseOfflineCertPem('-----BEGIN LICENSE CERTIFICATE-----\n{}\n-----END MACHINE CERTIFICATE-----'),
      /Invalid or mismatched PEM/,
    );

    // canonicalJson (RFC 8785)
    assert.strictEqual(
      cryptoMod.canonicalJson({
        b: [1, undefined, () => {}, Symbol('x'), -0],
        a: { z: 1, Z: 2, skip: undefined, fn: () => {} },
        d: new Date('2026-12-09T05:00:00.000Z'),
      }),
      '{"a":{"Z":2,"z":1},"b":[1,null,null,null,0],"d":"2026-12-09T05:00:00.000Z"}',
    );
    assert.throws(() => cryptoMod.canonicalJson({ x: Number.NaN }), TypeError);
    assert.throws(() => cryptoMod.canonicalJson({ x: Number.POSITIVE_INFINITY }), TypeError);
    assert.throws(() => cryptoMod.canonicalJson({ x: 1n }), TypeError);

    // X25519 + HKDF session key symmetry & AES-256-GCM chunk decrypt + AAD
    const alice = generateKeyPairSync('x25519');
    const bob = generateKeyPairSync('x25519');
    const alicePubRaw = alice.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const bobPubRaw = bob.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const sNonce = randomBytes(32);
    const cNonce = randomBytes(32);
    const keyA = cryptoMod.deriveTlsSessionKey({
      privateKey: alice.privateKey,
      peerPublicKeyRaw32: bobPubRaw,
      serverNonceRaw: sNonce,
      clientNonceRaw: cNonce,
    });
    const keyB = cryptoMod.deriveTlsSessionKey({
      privateKey: bob.privateKey,
      peerPublicKeyRaw32: alicePubRaw,
      serverNonceRaw: sNonce,
      clientNonceRaw: cNonce,
    });
    assert.strictEqual(keyA.length, 32);
    assert.deepStrictEqual(keyA, keyB);

    const chunkPlain = Buffer.from('secure binary chunk payload 0123456789', 'utf8');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', keyA, iv);
    cipher.setAAD(Buffer.from('artifact-1|0|2', 'utf8'));
    const ct = Buffer.concat([cipher.update(chunkPlain), cipher.final()]);
    const tag = cipher.getAuthTag();
    const decrypted = cryptoMod.decryptTlsChunk({
      sessionKey: keyB,
      fileid: 'artifact-1',
      chunkIndex: 0,
      totalChunks: 2,
      ciphertextB64: ct.toString('base64'),
      ivB64: iv.toString('base64'),
      tagB64: tag.toString('base64'),
    });
    assert.deepStrictEqual(decrypted, chunkPlain);
    // Wrong chunkIndex AAD MUST fail auth tag
    assert.throws(() =>
      cryptoMod.decryptTlsChunk({
        sessionKey: keyB,
        fileid: 'artifact-1',
        chunkIndex: 1,
        totalChunks: 2,
        ciphertextB64: ct.toString('base64'),
        ivB64: iv.toString('base64'),
        tagB64: tag.toString('base64'),
      }),
    );
  });

  // --- 3. server.mjs ---
  let certTmpDir = null;
  let certInfo = null;
  await runCase('server: getFreePort, generateSelfSignedCert SAN + 0o600 key + computeSpkiSha256, temp dir 0o700 cleanup', async () => {
    const p1 = await serverMod.getFreePort();
    const p2 = await serverMod.getFreePort();
    assert.ok(Number.isInteger(p1) && p1 > 0 && p1 <= 65535);
    assert.ok(Number.isInteger(p2) && p2 > 0 && p2 <= 65535);

    certTmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-selfcheck-cert-'));
    await chmod(certTmpDir, 0o700);
    assert.strictEqual(statSync(certTmpDir).mode & 0o777, 0o700);

    certInfo = serverMod.generateSelfSignedCert(path.join(certTmpDir, 'certs'), 'localhost');
    assert.ok(existsSync(certInfo.certPath));
    assert.ok(existsSync(certInfo.keyPath));
    assert.strictEqual(statSync(certInfo.keyPath).mode & 0o777, 0o600);
    assert.match(certInfo.spkiSha256, /^[0-9a-f]{64}$/);

    const pemStr = readFileSync(certInfo.certPath, 'utf8');
    assert.strictEqual(serverMod.computeSpkiSha256(pemStr), certInfo.spkiSha256);
    const x509 = new X509Certificate(pemStr);
    assert.strictEqual(x509.checkHost('localhost'), 'localhost');
    assert.strictEqual(x509.checkIP('127.0.0.1'), '127.0.0.1');

    // spawnIsolatedServer mid-boot abort via onStopHandle + AbortSignal cleans up tempDir cleanly
    const bootAc = new AbortController();
    let capturedStop = null;
    await assert.rejects(
      () =>
        serverMod.spawnIsolatedServer({
          prefix: 'sls-selfcheck-abort-',
          skipSeed: true,
          signal: bootAc.signal,
          onStopHandle: (stopFn) => {
            capturedStop = stopFn;
            bootAc.abort(new Error('simulated mid-boot SIGINT'));
          },
        }),
      /aborted/i,
    );
    assert.strictEqual(typeof capturedStop, 'function');
    await capturedStop();

    // waitForReady aborts immediately when signal aborts
    const waitAc = new AbortController();
    setTimeout(() => waitAc.abort(), 30);
    await assert.rejects(
      () => serverMod.waitForReady(`http://127.0.0.1:${p1}`, 5000, { signal: waitAc.signal }),
      /Aborted/,
    );
  });

  // --- 4. tls-client.mjs (FrameDecoder + live loopback TLS 1.3 micro-server) ---
  await runCase('tls-client: encodeFrame, FrameDecoder (1-byte split, coalesced, oversized, zero-len) & live TLS 1.3 handshake + SPKI pin + chunk download + SESSION_REVOKED', async () => {
    const f1 = { type: 'PING', seq: 1 };
    const f2 = { type: 'PONG', seq: 2, nested: { ok: true } };
    const wire = Buffer.concat([tlsMod.encodeFrame(f1), tlsMod.encodeFrame(f2)]);

    // 1-byte split test
    const decSplit = new tlsMod.FrameDecoder({ maxFrameBytes: 4096 });
    const outSplit = [];
    for (let i = 0; i < wire.length; i++) {
      outSplit.push(...decSplit.push(wire.subarray(i, i + 1)));
    }
    assert.deepStrictEqual(outSplit, [f1, f2]);
    assert.strictEqual(decSplit.bufferedBytes, 0);

    // Coalesced single-chunk test
    const decCoal = new tlsMod.FrameDecoder({ maxFrameBytes: 4096 });
    assert.deepStrictEqual(decCoal.push(wire), [f1, f2]);

    // Zero-length & oversized rejection
    const zeroHdr = Buffer.alloc(4);
    zeroHdr.writeUInt32BE(0, 0);
    assert.throws(() => new tlsMod.FrameDecoder({ maxFrameBytes: 128 }).push(zeroHdr), RangeError);

    const bigHdr = Buffer.alloc(4);
    bigHdr.writeUInt32BE(129, 0);
    assert.throws(() => new tlsMod.FrameDecoder({ maxFrameBytes: 128 }).push(bigHdr), RangeError);

    // Caller Buffer mutation after partial push MUST NOT corrupt buffered bytes
    const aliasWire = tlsMod.encodeFrame({ type: 'ALIAS_SAFE', seq: 99 });
    const aliasDec = new tlsMod.FrameDecoder({ maxFrameBytes: 4096 });
    const firstPart = Buffer.from(aliasWire.subarray(0, 10));
    assert.deepStrictEqual(aliasDec.push(firstPart), []);
    firstPart.fill(0x58);
    assert.deepStrictEqual(aliasDec.push(aliasWire.subarray(10)), [{ type: 'ALIAS_SAFE', seq: 99 }]);

    // Invalid UTF-8 bytes inside JSON payload MUST throw instead of turning into U+FFFD
    const badUtf8Payload = Buffer.concat([
      Buffer.from('{"a":"', 'utf8'),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('"}', 'utf8'),
    ]);
    const badUtf8Hdr = Buffer.alloc(4);
    badUtf8Hdr.writeUInt32BE(badUtf8Payload.byteLength, 0);
    const utf8Dec = new tlsMod.FrameDecoder({ maxFrameBytes: 4096 });
    assert.throws(() => utf8Dec.push(Buffer.concat([badUtf8Hdr, badUtf8Payload])), SyntaxError);
    // Decoder stays functional for valid frames afterwards
    assert.deepStrictEqual(utf8Dec.push(tlsMod.encodeFrame({ ok: true })), [{ ok: true }]);

    // Live loopback TLS 1.3 micro-server
    const { publicKey: edPub, privateKey: edPriv } = generateKeyPairSync('ed25519');
    const edJwk = edPub.export({ format: 'jwk' });
    const kid = cryptoMod.computeJwkThumbprint(edJwk);
    const jwks = { keys: [{ kty: 'OKP', crv: 'Ed25519', kid, x: edJwk.x, status: 'active' }] };

    const signFrame = (obj) => {
      const sig = sign(null, Buffer.from(cryptoMod.canonicalJson(obj), 'utf8'), edPriv).toString('base64');
      return { ...obj, signature: sig };
    };

    const fileBytes = Buffer.from('TLS 1.3 Protocol v2 encrypted multi-chunk test payload! '.repeat(20), 'utf8');
    const fileSha256 = createHash('sha256').update(fileBytes).digest('hex');

    const tlsServer = tls.createServer(
      {
        cert: readFileSync(certInfo.certPath),
        key: readFileSync(certInfo.keyPath),
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
      },
      (socket) => {
        const srvX25519 = generateKeyPairSync('x25519');
        const srvPubRaw = srvX25519.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
        const serverNonceRaw = randomBytes(32);
        let sessionKey = null;

        const hello = signFrame({
          type: 'SERVER_HELLO',
          protocol_version: 2,
          server_nonce: serverNonceRaw.toString('base64url'),
          server_time: Date.now(),
          server_x25519_pub: srvPubRaw.toString('base64url'),
          kid,
        });
        socket.write(tlsMod.encodeFrame(hello));

        const decoder = new tlsMod.FrameDecoder({ maxFrameBytes: 65_536 });
        socket.on('data', (chunk) => {
          const frames = decoder.push(chunk);
          for (const frame of frames) {
            if (frame.type === 'AUTH_REQUEST') {
              const clientPubRaw = Buffer.from(frame.payload.client_x25519_pub, 'base64url');
              const clientNonceRaw = Buffer.from(frame.nonce, 'base64url');
              sessionKey = cryptoMod.deriveTlsSessionKey({
                privateKey: srvX25519.privateKey,
                peerPublicKeyRaw32: clientPubRaw,
                serverNonceRaw,
                clientNonceRaw,
              });
              socket.write(
                tlsMod.encodeFrame(
                  signFrame({
                    type: 'AUTH_RESPONSE',
                    server_time: Date.now(),
                    nonce: frame.nonce,
                    kid,
                    payload: { valid: true, code: 'VALID', lease_token: 'lease_mock_1' },
                  }),
                ),
              );
            } else if (frame.type === 'DOWNLOAD_REQUEST') {
              const fid = frame.payload.fileid;
              const half = Math.floor(fileBytes.length / 2);
              const parts = [fileBytes.subarray(0, half), fileBytes.subarray(half)];
              socket.write(
                tlsMod.encodeFrame(
                  signFrame({
                    type: 'DOWNLOAD_META',
                    server_time: Date.now(),
                    nonce: frame.nonce,
                    kid,
                    payload: { fileid: fid, total_bytes: fileBytes.length, total_chunks: parts.length },
                  }),
                ),
              );
              for (let idx = 0; idx < parts.length; idx++) {
                const iv = randomBytes(12);
                const cipher = createCipheriv('aes-256-gcm', sessionKey, iv);
                cipher.setAAD(Buffer.from(`${fid}|${idx}|${parts.length}`, 'utf8'));
                const ct = Buffer.concat([cipher.update(parts[idx]), cipher.final()]);
                const tag = cipher.getAuthTag();
                socket.write(
                  tlsMod.encodeFrame({
                    type: 'DOWNLOAD_CHUNK',
                    server_time: Date.now(),
                    nonce: frame.nonce,
                    payload: {
                      fileid: fid,
                      chunk_index: idx,
                      total_chunks: parts.length,
                      ciphertext: ct.toString('base64'),
                      iv: iv.toString('base64'),
                      tag: tag.toString('base64'),
                    },
                  }),
                );
              }
              socket.write(
                tlsMod.encodeFrame(
                  signFrame({
                    type: 'DOWNLOAD_COMPLETE',
                    server_time: Date.now(),
                    nonce: frame.nonce,
                    kid,
                    payload: { fileid: fid, total_bytes: fileBytes.length, sha256: fileSha256 },
                  }),
                ),
              );
              // Push SESSION_REVOKED shortly after download completes
              setTimeout(() => {
                if (!socket.destroyed) {
                  socket.write(
                    tlsMod.encodeFrame(
                      signFrame({
                        type: 'SESSION_REVOKED',
                        server_time: Date.now(),
                        nonce: serverNonceRaw.toString('base64url'),
                        kid,
                        payload: { reason: 'admin_kick', code: 'REVOKED' },
                      }),
                    ),
                  );
                }
              }, 20);
            }
          }
        });
      },
    );

    await new Promise((resolve, reject) => {
      tlsServer.once('error', reject);
      tlsServer.listen(0, '127.0.0.1', resolve);
    });
    const tlsPort = tlsServer.address().port;

    try {
      // Wrong SPKI pin MUST be rejected AND close socket
      const badClient = new tlsMod.TlsLicenseClient({ jwks });
      await assert.rejects(
        () =>
          badClient.connect({
            host: '127.0.0.1',
            port: tlsPort,
            caCertPath: certInfo.certPath,
            pinSpki: '0'.repeat(64),
          }),
        /SPKI pin mismatch/,
      );
      assert.strictEqual(badClient.socket, null, 'failed SPKI pin connect must close and clear socket');

      // Wrong JWKS on SERVER_HELLO verification MUST reject AND close socket (zero socket leak)
      const { publicKey: wrongPub } = generateKeyPairSync('ed25519');
      const wrongJwk = wrongPub.export({ format: 'jwk' });
      const wrongJwks = {
        keys: [{ kty: 'OKP', crv: 'Ed25519', kid: cryptoMod.computeJwkThumbprint(wrongJwk), x: wrongJwk.x, status: 'active' }],
      };
      const badJwksClient = new tlsMod.TlsLicenseClient({ jwks: wrongJwks });
      await assert.rejects(
        () =>
          badJwksClient.connect({
            host: '127.0.0.1',
            port: tlsPort,
            caCertPath: certInfo.certPath,
            minVersion: 'TLSv1.3',
            maxVersion: 'TLSv1.3',
            pinSpki: certInfo.spkiSha256,
          }),
        /not found in JWKS/,
      );
      assert.strictEqual(badJwksClient.socket, null, 'failed SERVER_HELLO verify must close and clear socket');

      // Valid SPKI pin + TLS 1.3 + signed SERVER_HELLO + auth + encrypted download + SESSION_REVOKED
      const client = new tlsMod.TlsLicenseClient({ jwks });
      try {
        const hello = await client.connect({
          host: '127.0.0.1',
          port: tlsPort,
          caCertPath: certInfo.certPath,
          minVersion: 'TLSv1.3',
          maxVersion: 'TLSv1.3',
          pinSpki: certInfo.spkiSha256,
        });
        assert.strictEqual(client.protocol, 'TLSv1.3');
        assert.strictEqual(hello.protocol_version, 2);

        const authRes = await client.auth({ product: 'demo', licenseKey: 'E2A9-TEST', fingerprint: 'a'.repeat(64) });
        assert.strictEqual(authRes.payload.valid, true);
        assert.strictEqual(client.leaseToken, 'lease_mock_1');

        const dl = await client.downloadFile('pkg-v1');
        assert.deepStrictEqual(dl.buffer, fileBytes);
        assert.strictEqual(dl.sha256, fileSha256);

        const revoked = await client.waitForRevoked(2000);
        assert.strictEqual(revoked.type, 'SESSION_REVOKED');
        assert.strictEqual(revoked.payload.reason, 'admin_kick');
      } finally {
        await client.close();
      }
    } finally {
      await new Promise((resolve) => tlsServer.close(resolve));
      if (certTmpDir) {
        await rm(certTmpDir, { recursive: true, force: true });
        assert.strictEqual(existsSync(certTmpDir), false);
      }
    }
  });

  // --- 5. http.mjs & webhook-receiver.mjs ---
  await runCase('http & webhook-receiver: cookie jar (Expires comma + Max-Age=0), CSRF, multipart ordering, signedPost valid/tamper, SSE, webhook 200/500/302', async () => {
    const { publicKey: edPub, privateKey: edPriv } = generateKeyPairSync('ed25519');
    const edJwk = edPub.export({ format: 'jwk' });
    const kid = cryptoMod.computeJwkThumbprint(edJwk);
    const jwksPayload = { keys: [{ kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA', kid, x: edJwk.x, status: 'active' }] };

    let lastMultipartRaw = '';
    let lastAcceptEncoding = '';
    const sseSockets = new Set();

    const mockServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyBuf = Buffer.concat(chunks);
        const url = new URL(req.url, 'http://127.0.0.1');

        if (req.method === 'GET' && url.pathname === '/.well-known/jwks.json') {
          const out = Buffer.from(JSON.stringify(jwksPayload), 'utf8');
          res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'public, max-age=300' });
          res.end(out);
          return;
        }

        if (req.method === 'POST' && url.pathname === '/api/v1/admin/auth/login') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': [
              'sls_sid=opaque_session_val; Path=/; HttpOnly; SameSite=Strict; Expires=Wed, 09 Dec 2099 05:00:00 GMT',
              'sls_aux=aux_val; Path=/; SameSite=Strict',
            ],
          });
          res.end(JSON.stringify({ success: true, data: { user: { username: 'admin' }, csrfToken: 'csrf_tok_123' } }));
          return;
        }

        if (req.method === 'POST' && url.pathname === '/api/v1/admin/check-csrf') {
          const ok =
            req.headers.cookie?.includes('sls_sid=opaque_session_val') &&
            req.headers.cookie?.includes('sls_aux=aux_val') &&
            req.headers['x-csrf-token'] === 'csrf_tok_123';
          res.writeHead(ok ? 200 : 403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ success: ok }));
          return;
        }

        if (req.method === 'POST' && url.pathname === '/api/v1/admin/auth/logout') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': ['sls_sid=; Path=/; Max-Age=0'],
          });
          res.end(JSON.stringify({ success: true }));
          return;
        }

        if (req.method === 'POST' && url.pathname === '/api/v1/admin/files/upload') {
          lastMultipartRaw = bodyBuf.toString('latin1');
          const ctHeader = req.headers['content-type'] || '';
          res.writeHead(201, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ success: true, data: { bytes: bodyBuf.byteLength, contentType: ctHeader } }));
          return;
        }

        if (req.method === 'GET' && url.pathname === '/api/v1/admin/test-rfc6265-cookies') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': [
              'maxage_wins=still_valid; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
              'empty_maxage=kept_valid; Path=/; Max-Age=; Expires=Wed, 09 Dec 2099 05:00:00 GMT',
            ],
          });
          res.end(JSON.stringify({ success: true }));
          return;
        }

        if (req.method === 'GET' && url.pathname === '/api/v1/admin/realtime/stream') {
          sseSockets.add(res);
          res.on('close', () => sseSockets.delete(res));
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
          });
          res.write(': heartbeat ping\n\n');
          res.write('id: evt-1\nevent: license.revoked\ndata: {"licenseId":"lic_1"}\n\n');
          res.write('id: evt-2\ndata: plain-text-event\n\n');
          return;
        }

        if (req.method === 'GET' && url.pathname === '/api/v1/admin/realtime/split-crlf') {
          sseSockets.add(res);
          res.on('close', () => sseSockets.delete(res));
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
          });
          res.write('event: multi\r\ndata: line1\r');
          const t = setTimeout(() => {
            if (!res.writableEnded) {
              res.write('\ndata: line2\r\n\r\n');
              res.end();
            }
          }, 25);
          t.unref();
          return;
        }

        if (req.method === 'GET' && url.pathname === '/api/v1/admin/realtime/slow-headers') {
          sseSockets.add(res);
          res.on('close', () => sseSockets.delete(res));
          // Deliberately delay headers so client can abort before response headers arrive
          return;
        }

        if (req.method === 'POST' && (url.pathname === '/api/v1/client/validate' || url.pathname === '/api/v1/client/tampered')) {
          lastAcceptEncoding = req.headers['accept-encoding'] || '';
          const reqNonce = req.headers['x-request-nonce'] || 'none';
          const outObj = { success: true, valid: true, code: 'VALID', nonce: reqNonce };
          const rawOut = Buffer.from(JSON.stringify(outObj), 'utf8');
          const serverTime = String(Date.now());
          const dateStr = new Date().toUTCString();
          const digest = `sha-256=${createHash('sha256').update(rawOut).digest('base64')}`;
          const canonical = cryptoMod.buildCanonicalSigningString({
            method: 'POST',
            pathAndQuery: req.url,
            host: req.headers.host,
            date: dateStr,
            serverTime,
            responseNonce: reqNonce,
            digest,
          });
          const sigB64 = sign(null, Buffer.from(canonical, 'utf8'), edPriv).toString('base64');
          res.writeHead(200, {
            'content-type': 'application/json',
            date: dateStr,
            'x-server-time': serverTime,
            'x-response-nonce': reqNonce,
            digest,
            'x-license-signature': `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigB64}"`,
          });
          // Tamper body on /tampered endpoint so ClientApi MUST fail closed!
          res.end(url.pathname === '/api/v1/client/tampered' ? Buffer.from('{"valid":false}', 'utf8') : rawOut);
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: { code: 'NOT_FOUND' } }));
      });
    });

    await new Promise((resolve, reject) => {
      mockServer.once('error', reject);
      mockServer.listen(0, '127.0.0.1', resolve);
    });
    const baseUrl = `http://127.0.0.1:${mockServer.address().port}`;

    try {
      const admin = new httpMod.AdminClient(baseUrl);
      const loginRes = await admin.login('admin', 'secret');
      assert.strictEqual(loginRes.status, 200);
      assert.strictEqual(admin.csrfToken, 'csrf_tok_123');
      const sidCookie = admin.getCookie('sls_sid');
      assert.ok(sidCookie);
      assert.strictEqual(sidCookie.attributes.httpOnly, true);
      assert.strictEqual(sidCookie.attributes.sameSite, 'Strict');
      assert.ok(admin.getCookie('sls_aux'));

      // Mutation includes cookie + CSRF automatically
      const csrfOk = await admin.post('/api/v1/admin/check-csrf', { ping: 1 });
      assert.strictEqual(csrfOk.status, 200);

      // Omitting CSRF fails 403 cleanly (never throws on 4xx!)
      const csrfFail = await admin.post('/api/v1/admin/check-csrf', { ping: 1 }, { includeCsrf: false });
      assert.strictEqual(csrfFail.status, 403);

      // Multipart upload emits text fields BEFORE binary file part and strips duplicate Content-Type
      const binarySample = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x42]);
      const upRes = await admin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: 'prod_1', fileid: 'bin_1', version: '1.0.0' },
        filename: 'payload.bin',
        content: binarySample,
        contentType: 'application/octet-stream',
        headers: { 'Content-Type': 'application/json' },
      });
      assert.strictEqual(upRes.status, 201);
      assert.match(upRes.json.data.contentType, /^multipart\/form-data; boundary=/);
      assert.ok(!upRes.json.data.contentType.includes('application/json'));
      const fieldPos = lastMultipartRaw.indexOf('name="product_id"');
      const filePos = lastMultipartRaw.indexOf('name="file"; filename="payload.bin"');
      assert.ok(fieldPos >= 0 && filePos > fieldPos, 'multipart text fields must precede binary file part');
      assert.ok(lastMultipartRaw.includes(binarySample.toString('latin1')));

      // RFC 6265 Max-Age precedence over past Expires & empty Max-Age= ignored
      const cookieRfcRes = await admin.get('/api/v1/admin/test-rfc6265-cookies');
      assert.strictEqual(cookieRfcRes.status, 200);
      assert.strictEqual(admin.getCookie('maxage_wins')?.value, 'still_valid');
      assert.strictEqual(admin.getCookie('empty_maxage')?.value, 'kept_valid');

      // SSE event stream parsing + clean abort
      const sseEvents = [];
      const ac = new AbortController();
      for await (const evt of admin.openSse('/api/v1/admin/realtime/stream', { signal: ac.signal })) {
        sseEvents.push(evt);
        if (sseEvents.length === 2) {
          ac.abort();
          break;
        }
      }
      assert.deepStrictEqual(sseEvents, [
        { event: 'license.revoked', data: { licenseId: 'lic_1' }, id: 'evt-1' },
        { event: 'message', data: 'plain-text-event', id: 'evt-2' },
      ]);

      // SSE CRLF split across chunk boundaries MUST yield a single combined event
      const splitEvents = [];
      for await (const evt of admin.openSse('/api/v1/admin/realtime/split-crlf')) {
        splitEvents.push(evt);
      }
      assert.deepStrictEqual(splitEvents, [{ event: 'multi', data: 'line1\nline2', id: undefined }]);

      // SSE abort BEFORE response headers arrive MUST terminate cleanly (no AbortError)
      const preHeaderAc = new AbortController();
      setTimeout(() => preHeaderAc.abort(), 30);
      const preHeaderEvents = [];
      for await (const evt of admin.openSse('/api/v1/admin/realtime/slow-headers', { signal: preHeaderAc.signal })) {
        preHeaderEvents.push(evt);
      }
      assert.deepStrictEqual(preHeaderEvents, []);

      // Logout removes Max-Age=0 cookie cleanly
      await admin.logout();
      assert.strictEqual(admin.getCookie('sls_sid'), null);

      // ClientApi signedPost valid + tampered rejected + Accept-Encoding: identity
      const clientApi = new httpMod.ClientApi(baseUrl);
      const valRes = await clientApi.validate({ product: 'p1', licenseKey: 'K1' });
      assert.strictEqual(valRes.status, 200);
      assert.strictEqual(valRes.verified.kid, kid);
      assert.strictEqual(lastAcceptEncoding, 'identity');
      await assert.rejects(
        () => clientApi.signedPost('/api/v1/client/tampered', { product: 'p1' }),
        /Digest header mismatch/,
      );

      // Webhook receiver 200 / 500 / 302 + waitForDelivery
      const rx = await whMod.startWebhookReceiver();
      try {
        const waitP = rx.waitForDelivery((e) => e.json?.event === 'license.created', 3000);
        const r200 = await httpMod.rawRequest(rx.url, 'POST', '/hook', {
          body: { event: 'license.created' },
          headers: { 'webhook-id': 'msg_1' },
        });
        assert.strictEqual(r200.status, 200);
        const delivered = await waitP;
        assert.strictEqual(delivered.headers['webhook-id'], 'msg_1');
        assert.strictEqual(delivered.rawBody.toString('utf8'), '{"event":"license.created"}');

        rx.setStatus(500, { error: 'boom' });
        const r500 = await httpMod.rawRequest(rx.url, 'POST', '/hook', { body: { attempt: 2 } });
        assert.strictEqual(r500.status, 500);

        rx.setRedirect('http://127.0.0.1:9999/secret', 302);
        const r302 = await httpMod.rawRequest(rx.url, 'POST', '/hook', { body: { attempt: 3 } });
        assert.strictEqual(r302.status, 302);
        assert.strictEqual(r302.headers.get('location'), 'http://127.0.0.1:9999/secret');
        assert.strictEqual(rx.received.length, 3);
      } finally {
        await rx.close();
      }
    } finally {
      for (const s of sseSockets) s.end();
      await new Promise((resolve) => {
        mockServer.close(resolve);
        mockServer.closeAllConnections?.();
      });
    }
  });

  // --- 6. cli-runner.mjs ---
  await runCase('cli-runner: runProcess echo/exit/stdin/timeout & spawnProcess waitExit/kill', async () => {
    const ok = await cliMod.runProcess(process.execPath, ['-e', 'process.stdout.write("hello-e2e")']);
    assert.strictEqual(ok.code, 0);
    assert.strictEqual(ok.stdout, 'hello-e2e');
    assert.strictEqual(ok.timedOut, false);

    const stdinRes = await cliMod.runProcess(
      process.execPath,
      ['-e', 'let s=""; process.stdin.on("data",d=>s+=d); process.stdin.on("end",()=>{process.stdout.write(s.toUpperCase()); process.exit(7);});'],
      { stdin: 'abc123' },
    );
    assert.strictEqual(stdinRes.code, 7);
    assert.strictEqual(stdinRes.stdout, 'ABC123');

    const timeoutRes = await cliMod.runProcess(process.execPath, ['-e', 'setTimeout(()=>{}, 10000)'], {
      timeoutMs: 150,
    });
    assert.strictEqual(timeoutRes.timedOut, true);

    const fastHandle = cliMod.spawnProcess(process.execPath, [
      '-e',
      'process.stdout.write("fast-done"); process.exit(0);',
    ]);
    const fastExit = await fastHandle.waitExit(5000);
    assert.strictEqual(fastExit.code, 0);
    assert.strictEqual(fastExit.stdout, 'fast-done');

    const handle = cliMod.spawnProcess(process.execPath, [
      '-e',
      'process.stdout.write("ready\\n"); setTimeout(()=>{}, 10000);',
    ]);
    try {
      const deadline = Date.now() + 5000;
      while (!handle.stdoutBuf().includes('ready') && Date.now() < deadline) {
        await envMod.sleep(15);
      }
      assert.ok(handle.stdoutBuf().includes('ready'), `Expected child stdout to include "ready", got: ${JSON.stringify(handle.stdoutBuf())}`);
      const killed = await handle.kill('SIGTERM');
      assert.ok(killed.signal === 'SIGTERM' || killed.code !== 0);
    } finally {
      await handle.kill('SIGKILL');
    }
  });

  // --- 7. self-check anti-cheat linter unit tests ---
  await runCase('self-check: stripJsComments 1-to-1 offsets, regex/string safety, pagination objects, postfix ++/-- lexer, import evasions, options & tautologies', async () => {
    const complexSrc = [
      'const u = "http://x"; // line comment',
      '/* block\n comment */ const re = /^sig1=\\(/; const re2 = /[\']/;',
      'const t = `prefix ${a++ / 2} suffix`;',
      'const f = function () { return 1; } / 2; const g = cond ? { a: 1 } : { b: 2 };',
      'blk: { break blk; }\n/\\(/.test(s); const v = a?.b ?? c; const \\u{73}k = 1;',
    ].join('\n');
    const stripped = stripJsComments(complexSrc);
    const masked = stripJsComments(complexSrc, { maskStrings: true });
    assert.strictEqual(stripped.length, complexSrc.length, 'stripJsComments must preserve exact 1-to-1 length');
    assert.strictEqual(masked.length, complexSrc.length, 'stripJsComments(maskStrings:true) must preserve exact 1-to-1 length');

    const cleanSample = `
      import test, { describe } from 'node:test';
      import assert from 'node:assert/strict';
      import { uid } from '../lib/env.mjs';
      import { LicenseClient } from '../../../sdk/node/dist/index.js';
      // Comment mentioning test.skip and assert.ok(true) should be stripped cleanly
      const fakePayload = "test('T1-F01-99: fake', () => { doStuff(); }) import 'fastify' require('zod') test['skip']('x')";
      const fakeLibStr = "import { bogusSym } from '../lib/crypto.mjs'";
      test('T1-F01-01: validates URL, regex parens/quotes, pagination skip, if/block/labeled regex, and trailing comma', async () => {
        const url = 'http://127.0.0.1:3000/api/v1/test';
        const re1 = /^sig1=\\(/;
        const re2 = /\\);alg="ed25519"/;
        const re3 = /[']/;
        const params = { skip: 0, limit: 10 };
        const { skip, limit } = params;
        const skipVal = params['skip'];
        const optSkipVal = params?.['skip'];
        const optSkipProp = params?.skip;
        const spreadObj = { ...params };
        const s = '(';
        if (s.length > 0) /\\(/.test(s);
        if (s.length > 0) { Math.min(1, 2); }
        /\\(/.test(s);
        blk: { break blk; }
        /\\(/.test(s);
        function helperFn() { return 1; }
        /\\(/.test(s);
        const arrowBlock = () => { /\\(/.test(s); };
        const snippet = "example: test('sample', () => console.log(1))";
        const id = uid('p');
        assert.ok(url.startsWith('http://') && re1.test('sig1=(') && re2.test(');alg="ed25519"') && re3.test("'") && skip === 0 && limit === 10 && skipVal === 0 && optSkipVal === 0 && optSkipProp === 0 && spreadObj.limit === 10 && typeof LicenseClient !== 'undefined' && typeof describe === 'function' && typeof arrowBlock === 'function' && helperFn() === 1 && snippet.length > 0 && fakePayload.length > 0 && fakeLibStr.length > 0 && id.length > 0);
      },);
      test('T1-F01-02: default param with arrow', async (t = () => {}) => {
        assert.strictEqual(typeof t, 'object');
      });
      test('T1-F01-03: function expression with default object param', async function (t = {}) {
        assert.strictEqual(typeof t, 'object');
      });
    `;
    const cleanRes = lintTestFileSource(cleanSample, 'tests/e2e/tier1/sample.test.mjs');
    assert.strictEqual(cleanRes.ok, true, `Expected clean sample to pass, got: ${cleanRes.errors.join('; ')}`);
    assert.deepStrictEqual(cleanRes.testIds, ['T1-F01-01', 'T1-F01-02', 'T1-F01-03']);
    assert.strictEqual(extractTestsFromSource(cleanSample).length, 3);

    // Labeled block followed by regex `/\(/` must still extract test ID AND catch trailing tautology
    const labeledCheat = `test('T1-F01-01: labeled cheat', () => { const s = '('; blk: { break blk; }\n/\\(/.test(s); assert.ok(true); const y = 4 / 2; });`;
    const labeledRes = lintTestFileSource(labeledCheat, 'tests/e2e/tier1/bad.test.mjs');
    assert.strictEqual(labeledRes.ok, false, 'Expected labeled block + trailing assert.ok(true) to be rejected');
    assert.deepStrictEqual(labeledRes.testIds, ['T1-F01-01']);

    const cheatCases = [
      ['test.skip', `test.skip('T1-F01-01: skipped', () => { assert.strictEqual(1, 2); });`],
      ['spaced test . only', `test . only('T1-F01-01: spaced only', () => { assert.strictEqual(a, 1); });`],
      ['optional-chain test?.only', `test?.only('T1-F01-01: optchain only', () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped test.\\u0073kip', `test.\\u0073kip('T1-F01-01: u-skip', () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped test.\\u{6f}nly', `test.\\u{6f}nly('T1-F01-01: u-only', () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped ctx t.\\u0073kip()', `test('T1-F01-01: u-ctx-skip', (t) => { t.\\u0073kip(); assert.strictEqual(a, 1); });`],
      ['optional-chain ctx t.skip?.()', `test('T1-F01-01: opt-ctx-skip', (t) => { t.skip?.('bypassed'); assert.strictEqual(a, 1); });`],
      ['optional-chain ctx t.todo?.()', `test('T1-F01-01: opt-ctx-todo', (t) => { t.todo?.('bypassed'); assert.strictEqual(a, 1); });`],
      ['optional-chain ctx ctx?.skip?.()', `test('T1-F01-01: opt-ctx-both', (ctx) => { ctx?.skip?.(); assert.strictEqual(a, 1); });`],
      ['bracket test[skip]', `test['skip']('T1-F01-01: bracket skip', () => { assert.strictEqual(a, 1); });`],
      ['optional-chain bracket test?.[skip]', `test?.['skip']('T1-F01-01: optchain bracket skip', () => { assert.strictEqual(a, 1); });`],
      ['bracket it[only]', `it["only"]('T1-F01-01: bracket only', () => { assert.strictEqual(a, 1); });`],
      ['bracket describe[todo]', 'describe[`todo`]("suite", () => { test("T1-F01-01: x", () => { assert.strictEqual(a, 1); }); });'],
      ['bracket escaped test[\\x73kip]', `test['\\x73kip']('T1-F01-01: hex bracket skip', () => { assert.strictEqual(a, 1); });`],
      ['bracket context sub[skip]()', `test('T1-F01-01: ctx bracket', (sub) => { sub['skip'](); assert.strictEqual(a, 1); });`],
      ['optional-chain bracket context t[skip]?.()', `test('T1-F01-01: ctx bracket opt', (t) => { t['skip']?.('bypassed'); assert.strictEqual(a, 1); });`],
      ['optional-chain bracket context t?.[skip]?.()', `test('T1-F01-01: ctx bracket opt2', (t) => { t?.['skip']?.('bypassed'); assert.strictEqual(a, 1); });`],
      ['optional-chain bracket context sub[todo]?.()', `test('T1-F01-01: ctx bracket todo', (sub) => { sub['todo']?.(); assert.strictEqual(a, 1); });`],
      ['node:test named skip/todo import', `import { test, skip, todo } from 'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test aliased only import', `import { only as o } from 'node:test'; o('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test zero-space skip import', `import{skip}from'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test unicode-escaped skip import', `import { \\u0073kip } from 'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test braced unicode-escaped skip import', `import { \\u{73}kip as s } from 'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test string-named skip import', `import { 'skip' as s } from 'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['node:test re-export skip', `export { skip } from 'node:test'; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['dynamic destructured node:test skip', `const { skip } = await import('node:test'); test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['dynamic namespace node:test only', `const nt = await import('node:test'); nt.only('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['dynamic namespace node:test destructured skip', `const nt = await import('node:test'); const { skip } = nt; test('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['dynamic inline (await import(node:test)).skip', `(await import('node:test')).skip('T1-F01-01: ok', () => { assert.strictEqual(a, 1); });`],
      ['optional-chain top-level test?.({ skip: true })', `test?.('T1-F01-01: optcall skip', { skip: true }, () => { assert.strictEqual(a, 1); });`],
      ['optional-chain subtest t.test?.({ skip: true })', `test('T1-F01-01: sub opt', async (t) => { await t.test?.('child', { skip: true }, () => { assert.strictEqual(a, 1); }); });`],
      ['bracket subtest t[test]({ skip: true })', `test('T1-F01-01: sub bracket', async (t) => { await t['test']('child', { skip: true }, () => { assert.strictEqual(a, 1); }); });`],
      ['hex-escaped bracket subtest t[\\x74est]({ only: true })', `test('T1-F01-01: sub hex', async (t) => { await t['\\x74est']('child', { only: true }, () => { assert.strictEqual(a, 1); }); });`],
      ['{ skip: true }', `test('T1-F01-01: opt skip', { skip: true }, () => { assert.strictEqual(1, 2); });`],
      ['{ todo: true }', `test('T1-F01-01: opt todo', { todo: true }, () => { assert.strictEqual(1, 2); });`],
      ['{ only: true }', `test('T1-F01-01: opt only', { only: true }, () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped { \\u0073kip: true }', `test('T1-F01-01: u-opt skip', { \\u0073kip: true }, () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped shorthand { \\u{73}kip }', `const skip = true; test('T1-F01-01: u-opt short', { \\u{73}kip }, () => { assert.strictEqual(a, 1); });`],
      ['unicode-escaped getter { get \\u0073kip() {} }', `test('T1-F01-01: u-opt get', { get \\u0073kip() { return true; } }, () => { assert.strictEqual(a, 1); });`],
      ["quoted { 'skip': true }", `test('T1-F01-01: quoted skip', { 'skip': true }, () => { assert.strictEqual(a, 1); });`],
      ['quoted { "only": true }', `test('T1-F01-01: quoted only', { "only": true }, () => { assert.strictEqual(a, 1); });`],
      ['quoted { "todo": "later" }', `test('T1-F01-01: quoted todo', { "todo": "later" }, () => { assert.strictEqual(a, 1); });`],
      ["escaped quoted { '\\x73kip': true }", `test('T1-F01-01: escaped skip', { '\\x73kip': true }, () => { assert.strictEqual(a, 1); });`],
      ['getter { get skip() {} }', `test('T1-F01-01: getter skip', { get skip() { return true; } }, () => { assert.strictEqual(a, 1); });`],
      ["computed getter { get ['skip']() {} }", `test('T1-F01-01: comp getter', { get ['skip']() { return true; } }, () => { assert.strictEqual(a, 1); });`],
      ['arbitrary receiver sub.test({ skip: true })', `test('T1-F01-01: subtest', async (sub) => { await sub.test('child', { skip: true }, () => { assert.strictEqual(a, 1); }); });`],
      ['shorthand { skip }', `const skip = true; test('T1-F01-01: opt skip shorthand', { skip }, () => { assert.strictEqual(a, 1); });`],
      ['shorthand { todo }', `const todo = true; test('T1-F01-01: opt todo shorthand', { todo }, () => { assert.strictEqual(a, 1); });`],
      ['shorthand { only }', `const only = true; describe('suite', { only }, () => { test('T1-F01-01: x', () => { assert.strictEqual(a, 1); }); });`],
      ['bare assert(true)', `test('T1-F01-01: bare assert', () => { assert(true); });`],
      ['assert.ok(true)', `test('T1-F01-01: tautology', () => { assert.ok(true); });`],
      ['assert.strictEqual(true, true)', `test('T1-F01-01: tautology2', () => { assert.strictEqual(true, true); });`],
      ['postfix a++ / 2 cheat', `test('T1-F01-01: postfix++', () => { let a = 4, c = 8; const x = a++ / 2; assert.ok(true); const y = c / 2; });`],
      ['postfix arr[0]++ / 2 cheat', `test('T1-F01-01: arr++', () => { const arr = [4]; const x = arr[0]++ / 2; assert.ok(true); const y = 4 / 2; });`],
      ['postfix (a)-- / 2 cheat', `test('T1-F01-01: paren--', () => { let a = 4; const x = (a)-- / 2; assert.ok(true); const y = 4 / 2; });`],
      ['member obj.in / 2 cheat', `test('T1-F01-01: obj.in', () => { const obj = { in: 4 }; const x = obj.in / 2; assert.ok(true); const y = 4 / 2; });`],
      ['if-cond regex followed by assert.ok(true)', `test('T1-F01-01: if-re cheat', () => { const s = '('; if (s) /\\(/.test(s); assert.ok(true); const y = 4 / 2; });`],
      ['expr paren division followed by assert.ok(true)', `test('T1-F01-01: paren-div cheat', () => { const x = (a + b) / 2; assert.ok(true); const y = c / 2; });`],
      ['expr obj literal division followed by assert.ok(true)', `test('T1-F01-01: obj-div cheat', () => { const obj = { a: 1 }; const x = obj.a / 2; assert.ok(true); const y = 4 / 2; });`],
      ['expr function () {} / 2 followed by assert.ok(true)', `test('T1-F01-01: fn-expr-div', () => { const x = function () { return 1; } / 2; assert.ok(true); const y = 4 / 2; });`],
      ['expr async function () {} / 2 followed by assert.ok(true)', `test('T1-F01-01: async-fn-expr-div', () => { const x = async function () { return 1; } / 2; assert.ok(true); const y = 4 / 2; });`],
      ['expr class {} / 2 followed by assert.ok(true)', `test('T1-F01-01: class-expr-div', () => { const x = class { m() {} } / 2; assert.ok(true); const y = 4 / 2; });`],
      ['postfix a-- / 2 skip', `let a = 4, c = 8; const x = a-- / 2; test.skip('T1-F01-01: x', () => {}); const y = c / 2;`],
      ['empty test body', `test('T1-F01-01: empty', async () => { /* nothing */ });`],
      ['spaced empty semicolons arrow { ; ; }', `test('T1-F01-01: spaced semis', () => { ; ; });`],
      ['spaced empty semicolons fn { ; ; }', `test('T1-F01-01: fn spaced semis', function () { ; ; });`],
      ['empty test with default arrow param', `test('T1-F01-01: empty default arrow', async (t = () => {}) => {});`],
      ['empty fn with default obj param', `test('T1-F01-01: empty default fn', async function (t = {}) {});`],
      ['relative node_modules import', `import * as z from '../../../node_modules/zod/index.js'; test('T1-F01-01: x', () => { assert.ok(z); });`],
      ['relative node_modules/@sls import', `import x from '../../../node_modules/@sls/core/src/index.ts'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['relative @sls import', `import x from '../../../@sls/core/dist/index.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['bare evil-pkg/sdk/node/dist bypass', `import x from 'evil-pkg/sdk/node/dist/index.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal src import', `import x from '../../../server/src/app.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal dot-segment server/./src', `import x from '../../../server/./src/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal dotdot server/dist/../src', `import x from '../../../server/dist/../src/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal double-slash server//src', `import x from '../../../server//src/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal packages/core/./src', `import x from '../../../packages/core/./src/x.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal admin-panel/dist/../src', `import x from '../../../admin-panel/dist/../src/x.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['internal client/./src', `import x from '../../../client/./src/x.cpp'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['sdk masquerading traversal to server/src', `import x from '../../../sdk/node/dist/../../server/src/x.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['hex-escaped internal import \\x73rc', `import x from '../../../server/\\x73rc/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['unicode-escaped internal import \\u0073rc', `import x from '../../../server/\\u0073rc/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['codepoint-escaped internal import \\u{73}rc', `import x from '../../../server/\\u{73}rc/secret.mjs'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['parenthesized dynamic internal import', `test('T1-F01-01: x', async () => { const m = await import(('../../../server/src/secret.mjs')); assert.ok(m); });`],
      ['double-parenthesized dynamic npm import', `test('T1-F01-01: x', async () => { const m = await import((('fastify'))); assert.ok(m); });`],
      ['parenthesized dynamic 2nd-arg npm import', `test('T1-F01-01: x', async () => { const m = await import(('fastify'), { with: {} }); assert.ok(m); });`],
      ['parenthesized require npm import', `test('T1-F01-01: x', () => { const m = require(('zod')); assert.ok(m); });`],
      ['bare npm import', `import axios from 'axios'; test('T1-F01-01: x', () => { assert.ok(axios); });`],
      ['zero-space import from', `import fastify from'fastify'; test('T1-F01-01: x', () => { assert.ok(fastify); });`],
      ['zero-space named internal import', `import{x}from'../../../packages/core/src/foo.js'; test('T1-F01-01: x', () => { assert.ok(x); });`],
      ['dynamic template internal import', 'test("T1-F01-01: x", async () => { const m = await import(`../../../server/src/app.js`); assert.ok(m); });'],
      ['dynamic 2nd-arg npm import', `test('T1-F01-01: x', async () => { const m = await import('fastify', { with: {} }); assert.ok(m); });`],
      ['side-effect npm import', `import'fastify'; test('T1-F01-01: x', () => { assert.ok(1); });`],
      ['export-star npm re-export', `export*from'fastify'; test('T1-F01-01: x', () => { assert.ok(1); });`],
      [
        'duplicate IDs',
        `test('T1-F01-01: a', () => { assert.strictEqual(a, 1); }); test('T1-F01-01: b', () => { assert.strictEqual(b, 2); });`,
      ],
    ];

    for (const [label, badSrc] of cheatCases) {
      const res = lintTestFileSource(badSrc, 'tests/e2e/tier1/bad.test.mjs');
      assert.strictEqual(res.ok, false, `Expected lintTestFileSource to reject ${label}`);
    }
  });

  // --- 8. playwright_helper.py import & API probe (zero __pycache__) ---
  await runCase('playwright_helper.py: Python -B import, load_e2e_env, BrowserAuditContext 4xx-only guard', async () => {
    const libDir = path.join(rootDir, 'lib');
    const probeCode = [
      'import json, sys',
      `sys.path.insert(0, ${JSON.stringify(libDir)})`,
      'import playwright_helper as ph',
      'ctx = ph.BrowserAuditContext()',
      'assert hasattr(ph, "load_e2e_env")',
      'assert hasattr(ph, "emit_json_result")',
      'assert hasattr(ctx, "assert_no_storage_tokens")',
      'assert hasattr(ctx, "login_admin")',
      'assert hasattr(ctx, "assert_no_horizontal_overflow")',
      'assert hasattr(ctx, "assert_clean_audit")',
      'with ctx.expect_http_error_status({401, 404}):',
      '    assert ctx._current_expected_4xx() == {401, 404}',
      'try:',
      '    with ctx.expect_http_error_status({500}):',
      '        pass',
      '    raise SystemExit("500 must not be suppressible")',
      'except ValueError:',
      '    pass',
      'print(json.dumps({"ok": True}))',
    ].join('\n');

    const res = await cliMod.runProcess(PYTHON_BIN, ['-B', '-c', probeCode], {
      env: { PYTHONDONTWRITEBYTECODE: '1' },
      timeoutMs: 15_000,
    });
    assert.strictEqual(res.code, 0, `Python probe failed: ${res.stderr}`);
    assert.deepStrictEqual(JSON.parse(res.stdout.trim()), { ok: true });
    assert.strictEqual(existsSync(path.join(libDir, '__pycache__')), false, 'must not create __pycache__');
  });

  return passed;
}

/**
 * Execute the full E2E self-check suite:
 *  - `node --check` on every `.mjs` file in scope
 *  - `python3 -m py_compile` (using temp `PYTHONPYCACHEPREFIX`, deleted in `finally`) + Playwright check
 *  - Dynamic import of all `lib/*.mjs` + verification of all `SCOPE.md` exports + static import validation
 *  - Anti-cheat & contract lint + coverage thresholds by `--tier`
 *  - Comprehensive genuine unit self-tests of every harness module
 *
 * @param {{ rootDir?: string, tier?: string, json?: boolean }} [options={}]
 */
export async function runSelfCheck({ rootDir = DEFAULT_E2E_ROOT, tier = 'all', json = false } = {}) {
  const errors = [];
  const warnings = [];
  const selectedTiers = getSelectedTiers(tier);
  const tierFilesMap = discoverTierFiles(rootDir);

  // Collect scoped .mjs and .py files
  const harnessMjs = [
    path.join(rootDir, 'run.mjs'),
    path.join(rootDir, 'self-check.mjs'),
    ...walkFiles(path.join(rootDir, 'lib'), (_, name) => name.endsWith('.mjs')),
  ].filter((f) => existsSync(f));

  const scopedTierMjs = [];
  const scopedPy = walkFiles(path.join(rootDir, 'lib'), (_, name) => name.endsWith('.py'));
  for (const t of selectedTiers) {
    scopedTierMjs.push(...tierFilesMap[t]);
    scopedPy.push(...walkFiles(path.join(rootDir, `tier${t}`), (_, name) => name.endsWith('.py')));
  }

  const allScopedMjs = [...new Set([...harnessMjs, ...scopedTierMjs])];

  // 1. Node syntax check (`node --check`)
  for (const file of allScopedMjs) {
    try {
      await execFileAsync(process.execPath, ['--check', file], { timeout: 15_000 });
    } catch (err) {
      errors.push(`Syntax check failed for ${path.relative(rootDir, file)}: ${err.stderr || err.message}`);
    }
  }

  // 2. Python syntax check (`py_compile` with temp PYTHONPYCACHEPREFIX) + Playwright verification
  const pycacheTmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-pycache-'));
  try {
    for (const pyFile of scopedPy) {
      try {
        await execFileAsync(PYTHON_BIN, ['-m', 'py_compile', pyFile], {
          env: {
            ...process.env,
            PYTHONPYCACHEPREFIX: pycacheTmpDir,
          },
          timeout: 15_000,
        });
      } catch (err) {
        errors.push(`Python py_compile failed for ${path.relative(rootDir, pyFile)}: ${err.stderr || err.message}`);
      }
    }

    const browsersPath = process.env.PLAYWRIGHT_BROWSERS_PATH || '/opt/ms-playwright';
    if (!existsSync(browsersPath)) {
      errors.push(`Playwright browsers directory missing: ${browsersPath}`);
    }

    try {
      await execFileAsync(PYTHON_BIN, ['-B', '-c', 'import playwright.sync_api'], {
        env: {
          ...process.env,
          PYTHONDONTWRITEBYTECODE: '1',
          PLAYWRIGHT_BROWSERS_PATH: browsersPath,
        },
        timeout: 15_000,
      });
    } catch (err) {
      errors.push(`Python playwright.sync_api import failed: ${err.stderr || err.message}`);
    }
  } finally {
    await rm(pycacheTmpDir, { recursive: true, force: true });
  }

  // 3. Dynamic import all lib/*.mjs and verify SCOPE.md export contracts
  const libDir = path.join(rootDir, 'lib');
  const libModules = {};
  for (const [libFile, requiredExports] of Object.entries(REQUIRED_LIB_EXPORTS)) {
    const absPath = path.join(libDir, libFile);
    if (!existsSync(absPath)) {
      errors.push(`Missing required harness module: tests/e2e/lib/${libFile}`);
      continue;
    }
    try {
      const mod = await import(pathToFileURL(absPath).href);
      libModules[libFile] = mod;
      for (const sym of requiredExports) {
        if (!(sym in mod)) {
          errors.push(`Missing required export "${sym}" in tests/e2e/lib/${libFile}`);
        }
      }
    } catch (err) {
      errors.push(`Failed to import tests/e2e/lib/${libFile}: ${err.message}`);
    }
  }

  // 4. Static import symbol validation across all scoped .mjs files targeting lib/*.mjs
  //    AND zero-external / zero-internal import policy verification on harnessMjs
  const harnessMjsSet = new Set(harnessMjs);
  for (const file of allScopedMjs) {
    const rel = path.relative(rootDir, file);
    const src = readFileSync(file, 'utf8');
    const code = stripJsComments(src);
    const masked = stripJsComments(src, { maskStrings: true });
    if (harnessMjsSet.has(file)) {
      errors.push(...checkImportPolicy(code, masked, rel));
    }
    const staticImports = extractStaticLibImports(code, masked);
    for (const { specifier, symbols, line } of staticImports) {
      if (!specifier.startsWith('./') && !specifier.startsWith('../')) continue;
      const resolved = path.resolve(path.dirname(file), specifier);
      if (path.dirname(resolved) === libDir && resolved.endsWith('.mjs')) {
        const libBase = path.basename(resolved);
        const mod = libModules[libBase];
        if (!mod) {
          errors.push(
            `${rel}:${line}: imports from missing lib module "${specifier}".`,
          );
          continue;
        }
        for (const sym of symbols) {
          if (!(sym in mod)) {
            errors.push(
              `${rel}:${line}: imported symbol "${sym}" does not exist in tests/e2e/lib/${libBase}.`,
            );
          }
        }
      }
    }
  }

  // 5. Anti-cheat lint & test ID / threshold checks on scoped tier files
  const globalIds = new Map();
  const tierCounts = { 1: 0, 2: 0, 3: 0, 4: 0 };
  const featureCounts = {
    1: Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`F${String(i + 1).padStart(2, '0')}`, 0])),
    2: Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`F${String(i + 1).padStart(2, '0')}`, 0])),
  };

  for (const t of selectedTiers) {
    for (const testFile of tierFilesMap[t]) {
      const rel = path.relative(rootDir, testFile);
      const src = readFileSync(testFile, 'utf8');
      const lint = lintTestFileSource(src, rel);
      errors.push(...lint.errors);

      for (const entry of lint.tests) {
        if (entry.id) {
          if (globalIds.has(entry.id)) {
            errors.push(
              `Duplicate test ID "${entry.id}" in ${rel}:${entry.line} (already defined in ${globalIds.get(entry.id)}).`,
            );
          } else {
            globalIds.set(entry.id, `${rel}:${entry.line}`);
          }
          if (entry.tier === t) {
            tierCounts[t] += 1;
            if ((t === 1 || t === 2) && entry.feature && entry.feature in featureCounts[t]) {
              featureCounts[t][entry.feature] += 1;
            }
          }
        }
      }
    }
  }

  // Enforce coverage thresholds for selected tiers
  for (const t of selectedTiers) {
    const min = TIER_THRESHOLDS[t];
    if (tierCounts[t] < min) {
      errors.push(`Tier ${t} test count ${tierCounts[t]} is below mandatory minimum >= ${min}.`);
    }
    if (t === 1 || t === 2) {
      for (const [feat, count] of Object.entries(featureCounts[t])) {
        if (count < TIER_THRESHOLDS.perFeature) {
          errors.push(
            `Tier ${t} feature ${feat} has ${count} tests (mandatory floor >= ${TIER_THRESHOLDS.perFeature}).`,
          );
        }
      }
    }
  }

  const totalTests = tierCounts[1] + tierCounts[2] + tierCounts[3] + tierCounts[4];
  if (String(tier).toLowerCase() === 'all' && totalTests < TIER_THRESHOLDS.total) {
    errors.push(`Total E2E test count ${totalTests} is below mandatory minimum >= ${TIER_THRESHOLDS.total}.`);
  }

  // 6. Execute genuine unit self-tests for all harness modules (only if all lib modules imported cleanly)
  let unitTestsPassed = [];
  if (Object.keys(libModules).length === Object.keys(REQUIRED_LIB_EXPORTS).length) {
    try {
      unitTestsPassed = await runHarnessUnitSelfTests(libModules, rootDir);
    } catch (err) {
      errors.push(`Harness unit self-test failed: ${err?.stack || err?.message || String(err)}`);
    }
  }

  // 7. Verify zero __pycache__ artifacts remain anywhere inside rootDir
  const leftoverPycache = [];
  const checkPycache = (dir) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === '__pycache__') leftoverPycache.push(path.relative(rootDir, full));
        else checkPycache(full);
      } else if (entry.name.endsWith('.pyc')) {
        leftoverPycache.push(path.relative(rootDir, full));
      }
    }
  };
  checkPycache(rootDir);
  if (leftoverPycache.length > 0) {
    errors.push(`Found forbidden Python bytecode artifacts in tests/e2e/: ${leftoverPycache.join(', ')}`);
  }

  const report = {
    ok: errors.length === 0,
    tier: String(tier).toLowerCase(),
    checkedFiles: {
      mjs: allScopedMjs.length,
      py: scopedPy.length,
    },
    counts: {
      tier1: tierCounts[1],
      tier2: tierCounts[2],
      tier3: tierCounts[3],
      tier4: tierCounts[4],
      total: totalTests,
    },
    unitTestsPassed,
    warnings,
    errors,
  };

  if (json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const status = report.ok ? 'PASS' : 'FAIL';
    process.stdout.write(
      `[E2E self-check:${report.tier}] ${status} — ` +
        `mjs=${report.checkedFiles.mjs}, py=${report.checkedFiles.py}, ` +
        `unitSelfTests=${report.unitTestsPassed.length}, ` +
        `tierCounts=[T1:${tierCounts[1]}, T2:${tierCounts[2]}, T3:${tierCounts[3]}, T4:${tierCounts[4]}, Total:${totalTests}]\n`,
    );
    for (const u of report.unitTestsPassed) {
      process.stdout.write(`  ✔ ${u}\n`);
    }
    for (const err of report.errors) {
      process.stderr.write(`  ✖ ${err}\n`);
    }
  }

  return report;
}

// Allow direct CLI invocation: `node tests/e2e/self-check.mjs [--tier harness|1|2|3|4|all] [--json]`
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  let tier = 'all';
  let json = false;
  for (let i = 2; i < process.argv.length; i++) {
    const arg = process.argv[i];
    if (arg === '--json') json = true;
    else if (arg === '--tier' && i + 1 < process.argv.length) tier = process.argv[++i];
    else if (arg.startsWith('--tier=')) tier = arg.slice('--tier='.length);
  }
  const res = await runSelfCheck({ rootDir: DEFAULT_E2E_ROOT, tier, json });
  process.exit(res.ok ? 0 : 1);
}
