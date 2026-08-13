/**
 * Minimal TOML subset parser -- enough for `skill.toml`, no dependency.
 *
 * Supports: `[section]` headers, `key = value`, basic strings, integers,
 * floats, booleans, arrays (including multi-line), and inline tables.
 * Deliberately does NOT support: dotted keys, array-of-tables headers,
 * multi-line strings, or dates. A manifest parser with a large surface is an
 * attack surface; anything this cannot express does not belong in a manifest.
 */

export type TomlValue = string | number | boolean | TomlValue[] | { [k: string]: TomlValue };

export class TomlError extends Error {
  override readonly name = 'TomlError';
  constructor(message: string, readonly line: number) {
    super(`${message} (line ${line})`);
  }
}

export function parse(src: string): Record<string, TomlValue> {
  const root: Record<string, TomlValue> = {};
  let table: Record<string, TomlValue> = root;

  const lines = src.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripComment(lines[i]!);
    const trimmed = stripped.trim();
    if (trimmed === '') continue;

    // [section]
    const section = /^\[([A-Za-z0-9_.-]+)\]$/.exec(trimmed);
    if (section) {
      const path = section[1]!.split('.');
      let cur: Record<string, TomlValue> = root;
      for (const seg of path) {
        const next = cur[seg];
        if (next === undefined) {
          const fresh: Record<string, TomlValue> = {};
          cur[seg] = fresh;
          cur = fresh;
        } else if (typeof next === 'object' && next !== null && !Array.isArray(next)) {
          cur = next as Record<string, TomlValue>;
        } else {
          throw new TomlError(`cannot redefine '${seg}' as a table`, i + 1);
        }
      }
      table = cur;
      continue;
    }

    // key = value  (value may span lines when brackets/braces are open)
    const eq = trimmed.indexOf('=');
    if (eq < 0) throw new TomlError(`expected 'key = value', got ${JSON.stringify(trimmed)}`, i + 1);

    const key = trimmed.slice(0, eq).trim().replace(/^["']|["']$/g, '');
    let raw = trimmed.slice(eq + 1).trim();

    while (isUnbalanced(raw) && i + 1 < lines.length) {
      i++;
      raw += '\n' + stripComment(lines[i]!).trim();
    }
    if (isUnbalanced(raw)) throw new TomlError(`unterminated value for '${key}'`, i + 1);

    table[key] = parseValue(raw, i + 1);
  }

  return root;
}

// ---------------------------------------------------------------------------

function stripComment(line: string): string {
  let inStr: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (inStr) {
      if (c === '\\' && inStr === '"') { i++; continue; }
      if (c === inStr) inStr = null;
    } else if (c === '"' || c === "'") {
      inStr = c;
    } else if (c === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

/** True while a value has unclosed `[` or `{` outside of a string. */
function isUnbalanced(s: string): boolean {
  let depth = 0;
  let inStr: '"' | "'" | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (inStr) {
      if (c === '\\' && inStr === '"') { i++; continue; }
      if (c === inStr) inStr = null;
      continue;
    }
    if (c === '"' || c === "'") inStr = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
  }
  return depth > 0 || inStr !== null;
}

function parseValue(raw: string, line: number): TomlValue {
  const s = raw.trim();
  if (s === '') throw new TomlError('empty value', line);

  if (s.startsWith('[')) return parseArray(s, line);
  if (s.startsWith('{')) return parseInlineTable(s, line);
  if (s.startsWith('"') || s.startsWith("'")) return parseString(s, line);
  if (s === 'true') return true;
  if (s === 'false') return false;

  const num = Number(s.replace(/_/g, ''));
  if (!Number.isNaN(num)) return num;

  throw new TomlError(`unparseable value ${JSON.stringify(s)}`, line);
}

function parseString(s: string, line: number): string {
  const quote = s[0]!;
  if (!s.endsWith(quote) || s.length < 2) throw new TomlError('unterminated string', line);
  const body = s.slice(1, -1);
  if (quote === "'") return body; // literal string: no escapes
  return body.replace(/\\(["\\nrt])/g, (_, c: string) =>
    c === 'n' ? '\n' : c === 'r' ? '\r' : c === 't' ? '\t' : c,
  );
}

/** Split on top-level commas, honouring nested brackets, braces, and strings. */
function splitTop(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inStr: '"' | "'" | null = null;
  let start = 0;

  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (inStr) {
      if (c === '\\' && inStr === '"') { i++; continue; }
      if (c === inStr) inStr = null;
      continue;
    }
    if (c === '"' || c === "'") inStr = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(body.slice(start));
  return parts.map((p) => p.trim()).filter((p) => p !== '');
}

function parseArray(s: string, line: number): TomlValue[] {
  if (!s.endsWith(']')) throw new TomlError('unterminated array', line);
  return splitTop(s.slice(1, -1)).map((p) => parseValue(p, line));
}

function parseInlineTable(s: string, line: number): Record<string, TomlValue> {
  if (!s.endsWith('}')) throw new TomlError('unterminated inline table', line);
  const out: Record<string, TomlValue> = {};
  for (const pair of splitTop(s.slice(1, -1))) {
    const eq = pair.indexOf('=');
    if (eq < 0) throw new TomlError(`expected 'key = value' in inline table, got ${pair}`, line);
    const k = pair.slice(0, eq).trim().replace(/^["']|["']$/g, '');
    out[k] = parseValue(pair.slice(eq + 1), line);
  }
  return out;
}
