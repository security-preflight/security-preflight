// A small, total tokenizer for the command lines agents type, in POSIX shell, PowerShell and cmd syntax.
// It never executes or expands anything. What it cannot read becomes a "dynamic" word, which the classifier does not
// judge. It never throws and is linear in the input (nesting is capped).

import type { Dialect } from './types';

export interface Word {
  /** Text with quotes removed and escapes applied; dynamic parts are kept as typed. */
  text: string;
  /** Contains an expansion the tokenizer cannot resolve ($x, $(…), %X%, globs, ~). */
  dynamic: boolean;
  /** Was any part quoted. */
  quoted: boolean;
}

export interface Cmd {
  t: 'cmd';
  words: Word[];
  /** Bodies of heredocs and here-strings fed to this command. */
  heredocs: string[];
  /** Commands inside $(…), `…`, <(…) of this command's words. */
  subs: Item[][];
  /** Redirection targets (> file, >> file, < file). */
  redirects: string[];
  /** The redirection targets that are written (> file, >> file, &> file). */
  writes: string[];
}
export type Item = Cmd | { t: 'op'; op: string } | { t: 'open' } | { t: 'close' };

export const MAX_INPUT = 1024 * 1024;
const MAX_DEPTH = 8;

interface St {
  s: string;
  i: number;
  dialect: Dialect;
  depth: number;
  budget: { steps: number };
}

/** Parse a command line into items. Unbalanced quotes and parentheses are closed at the end of the input. */
export function tokenize(input: string, dialect: Dialect = 'posix'): Item[] {
  const s = input.length > MAX_INPUT ? input.slice(0, MAX_INPUT) : input;
  const st: St = { s, i: 0, dialect, depth: 0, budget: { steps: 0 } };
  try {
    return parseList(st, null);
  } catch {
    return [];
  }
}

function isSpace(c: string): boolean {
  return c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v' || c === '\u00a0';
}

function newCmd(): Cmd {
  return { t: 'cmd', words: [], heredocs: [], subs: [], redirects: [], writes: [] };
}

/** Parse until end of input, or until an unmatched closer (`)` for $( and subshells, `` ` `` for backticks). */
function parseList(st: St, closer: string | null): Item[] {
  const items: Item[] = [];
  const { s, dialect } = st;
  const ps = dialect === 'powershell';
  const cmdD = dialect === 'cmd';
  let cmd = newCmd();
  let word: Word | null = null;
  let pendingHeredocs: Array<{ delim: string; strip: boolean; target: Cmd }> = [];
  let redirectNext: false | 'in' | 'out' = false;
  const endWord = () => {
    if (!word) return;
    if (redirectNext) {
      cmd.redirects.push(word.text);
      if (redirectNext === 'out') cmd.writes.push(word.text);
      redirectNext = false;
    } else cmd.words.push(word);
    word = null;
  };
  const endCmd = () => {
    endWord();
    if (cmd.words.length || cmd.heredocs.length || cmd.subs.length || cmd.redirects.length) items.push(cmd);
    cmd = newCmd();
  };
  const op = (o: string) => {
    endCmd();
    items.push({ t: 'op', op: o });
  };
  const w = (): Word => (word ??= { text: '', dynamic: false, quoted: false });
  const readHeredocs = () => {
    // called after a newline: consume heredoc bodies in order
    for (const h of pendingHeredocs) {
      const lines: string[] = [];
      while (st.i < s.length) {
        let e = s.indexOf('\n', st.i);
        if (e < 0) e = s.length;
        let line = s.slice(st.i, e);
        st.i = Math.min(s.length, e + 1);
        if (line.endsWith('\r')) line = line.slice(0, -1);
        const cmp = h.strip ? line.replace(/^\t+/, '') : line;
        if (cmp === h.delim) break;
        lines.push(line);
      }
      h.target.heredocs.push(lines.join('\n'));
    }
    pendingHeredocs = [];
  };
  const nested = (close: string): Item[] => {
    if (st.depth >= MAX_DEPTH) {
      skipBalanced(st, close);
      return [];
    }
    st.depth++;
    const inner = parseList(st, close);
    st.depth--;
    return inner;
  };

  while (st.i < s.length) {
    if (++st.budget.steps > 4 * MAX_INPUT) break;
    const c = s[st.i];
    const atWordStart = word === null;
    // closers
    if (closer && c === closer && (closer !== ')' || true)) {
      if (closer === '`' || closer === ')' || closer === '}') {
        st.i++;
        endCmd();
        return items;
      }
    }
    if (isSpace(c)) {
      endWord();
      st.i++;
      continue;
    }
    // line continuation
    if (!ps && !cmdD && c === '\\' && s[st.i + 1] === '\n') {
      st.i += 2;
      continue;
    }
    if (!ps && !cmdD && c === '\\' && s[st.i + 1] === '\r' && s[st.i + 2] === '\n') {
      st.i += 3;
      continue;
    }
    if (ps && c === '`' && (s[st.i + 1] === '\n' || (s[st.i + 1] === '\r' && s[st.i + 2] === '\n'))) {
      st.i += s[st.i + 1] === '\n' ? 2 : 3;
      continue;
    }
    if (cmdD && c === '^' && (s[st.i + 1] === '\n' || s[st.i + 1] === '\r')) {
      st.i += s[st.i + 1] === '\n' ? 2 : 3;
      continue;
    }
    if (c === '\n') {
      op('\n');
      st.i++;
      if (pendingHeredocs.length) readHeredocs();
      continue;
    }
    // comments
    if (atWordStart && c === '#' && !cmdD) {
      while (st.i < s.length && s[st.i] !== '\n') st.i++;
      continue;
    }
    if (ps && atWordStart && c === '<' && s[st.i + 1] === '#') {
      const e = s.indexOf('#>', st.i + 2);
      st.i = e < 0 ? s.length : e + 2;
      continue;
    }
    if (
      cmdD &&
      atWordStart &&
      cmd.words.length === 0 &&
      (s.startsWith('::', st.i) || /^rem(\s|$)/i.test(s.slice(st.i, st.i + 4)))
    ) {
      while (st.i < s.length && s[st.i] !== '\n') st.i++;
      continue;
    }
    // separators
    if (c === ';' && !cmdD) {
      op(';');
      st.i++;
      continue;
    }
    if (c === '&') {
      if (s[st.i + 1] === '&') {
        op('&&');
        st.i += 2;
        continue;
      }
      if (!ps && !cmdD && s[st.i + 1] === '>') {
        endWord();
        st.i += s[st.i + 2] === '>' ? 3 : 2;
        redirectNext = 'out';
        continue;
      }
      if (ps && atWordStart && cmd.words.length === 0) {
        st.i++;
        continue;
      } // call operator: & "C:\x\npm.cmd" install
      op('&');
      st.i++;
      continue;
    }
    if (c === '|') {
      if (s[st.i + 1] === '|') {
        op('||');
        st.i += 2;
        continue;
      }
      op('|');
      st.i += s[st.i + 1] === '&' && !ps ? 2 : 1;
      continue;
    }
    // grouping
    if (c === '(' && atWordStart && !(ps && cmd.words.length > 0 && false)) {
      if (cmd.words.length === 0 || ps || cmdD) {
        endCmd();
        items.push({ t: 'open' });
        st.i++;
        const inner = nested(')');
        items.push(...inner, { t: 'close' });
        continue;
      }
    }
    if (c === ')') {
      st.i++;
      endCmd();
      if (closer === null) {
        items.push({ t: 'op', op: ';' });
        continue;
      }
      return items;
    }
    if (ps && c === '{' && atWordStart) {
      endCmd();
      items.push({ t: 'open' });
      st.i++;
      const inner = nested('}');
      items.push(...inner, { t: 'close' });
      continue;
    }
    if (ps && c === '}') {
      st.i++;
      endCmd();
      if (closer === null) continue;
      return items;
    }
    if (
      !ps &&
      !cmdD &&
      atWordStart &&
      cmd.words.length === 0 &&
      (c === '{' || c === '}') &&
      (isSpace(s[st.i + 1] ?? ' ') || s[st.i + 1] === '\n' || s[st.i + 1] === undefined)
    ) {
      st.i++;
      continue;
    }
    // redirections and heredocs
    if (!cmdD && !ps && c === '<' && s[st.i + 1] === '<') {
      endWord();
      if (s[st.i + 2] === '<') {
        st.i += 3;
        redirectNext = 'in';
        continue;
      } // here-string: next word is data
      st.i += 2;
      let strip = false;
      if (s[st.i] === '-') {
        strip = true;
        st.i++;
      }
      while (st.i < s.length && isSpace(s[st.i])) st.i++;
      const d = readWord(st);
      pendingHeredocs.push({ delim: d.text, strip, target: cmd });
      continue;
    }
    if (!cmdD && (c === '<' || c === '>') && s[st.i + 1] === '(' && !ps) {
      // process substitution <(…) >(…)
      st.i += 2;
      const inner = nested(')');
      cmd.subs.push(inner);
      w().dynamic = true;
      w().text += '<(…)';
      continue;
    }
    if (c === '>' || (c === '<' && !ps)) {
      // fd prefix such as 2> belongs to the redirection, not to the command
      const cw = word as Word | null;
      if (cw && /^\d+$/.test(cw.text) && !cw.quoted) word = null;
      else endWord();
      st.i++;
      if (s[st.i] === '>') st.i++;
      if (s[st.i] === '&') {
        st.i++;
        while (st.i < s.length && /[\d-]/.test(s[st.i])) st.i++;
        continue;
      }
      redirectNext = c === '>' ? 'out' : 'in';
      continue;
    }
    if (
      ps &&
      c === '@' &&
      (s[st.i + 1] === "'" || s[st.i + 1] === '"') &&
      (s[st.i + 2] === '\n' || s[st.i + 2] === '\r')
    ) {
      // here-string @' … '@ (body is data)
      const q = s[st.i + 1];
      const end = s.indexOf('\n' + q + '@', st.i + 2);
      const body = end < 0 ? s.slice(st.i + 2) : s.slice(st.i + 2, end);
      st.i = end < 0 ? s.length : end + 3;
      const ww = w();
      ww.quoted = true;
      ww.text += body.replace(/^\r?\n/, '');
      continue;
    }
    // a word part
    readPart(st, w, nestedSub => cmd.subs.push(nestedSub), nested);
  }
  endCmd();
  return items;
}

/** Skip to the matching closer without parsing (used past the nesting cap). */
function skipBalanced(st: St, close: string): void {
  const open = close === ')' ? '(' : close === '}' ? '{' : null;
  let depth = 1;
  while (st.i < st.s.length) {
    const c = st.s[st.i++];
    if (open && c === open) depth++;
    else if (c === close && --depth === 0) return;
  }
}

/** Read one plain word (used for heredoc delimiters). */
function readWord(st: St): Word {
  let word: Word | null = null;
  const w = () => (word ??= { text: '', dynamic: false, quoted: false });
  while (st.i < st.s.length && !isSpace(st.s[st.i]) && !/[;&|<>()\n]/.test(st.s[st.i]))
    readPart(
      st,
      w,
      () => {},
      () => [],
    );
  return word ?? { text: '', dynamic: false, quoted: false };
}

/** Read one part of a word at st.i: a quoted string, an expansion or one literal character. */
function readPart(st: St, w: () => Word, addSub: (items: Item[]) => void, nested: (close: string) => Item[]): void {
  const { s, dialect } = st;
  const c = s[st.i];
  const ps = dialect === 'powershell';
  const cmdD = dialect === 'cmd';
  if (c === "'" && !cmdD) {
    st.i++;
    const ww = w();
    ww.quoted = true;
    while (st.i < s.length) {
      const d = s[st.i];
      if (d === "'") {
        if (ps && s[st.i + 1] === "'") {
          ww.text += "'";
          st.i += 2;
          continue;
        }
        st.i++;
        return;
      }
      ww.text += d;
      st.i++;
    }
    return;
  }
  if (c === '"') {
    st.i++;
    const ww = w();
    ww.quoted = true;
    while (st.i < s.length) {
      const d = s[st.i];
      if (d === '"') {
        if ((ps || cmdD) && s[st.i + 1] === '"') {
          ww.text += '"';
          st.i += 2;
          continue;
        }
        st.i++;
        return;
      }
      if (!ps && !cmdD && d === '\\' && st.i + 1 < s.length && '$`"\\\n'.includes(s[st.i + 1])) {
        if (s[st.i + 1] !== '\n') ww.text += s[st.i + 1];
        st.i += 2;
        continue;
      }
      if (ps && d === '`' && st.i + 1 < s.length) {
        ww.text += psEscape(s[st.i + 1]);
        st.i += 2;
        continue;
      }
      if (!cmdD && (d === '$' || (d === '`' && !ps))) {
        readExpansion(st, ww, addSub, nested);
        continue;
      }
      if (cmdD && (d === '%' || d === '!')) {
        readCmdVar(st, ww);
        continue;
      }
      ww.text += d;
      st.i++;
    }
    return;
  }
  if (!ps && !cmdD && c === '\\') {
    const ww = w();
    if (st.i + 1 < s.length) ww.text += s[st.i + 1];
    ww.quoted = true;
    st.i += 2;
    return;
  }
  if (ps && c === '`') {
    const ww = w();
    if (st.i + 1 < s.length) ww.text += psEscape(s[st.i + 1]);
    st.i += 2;
    return;
  }
  if (cmdD && c === '^') {
    const ww = w();
    if (st.i + 1 < s.length) ww.text += s[st.i + 1];
    st.i += 2;
    return;
  }
  if (!cmdD && (c === '$' || (c === '`' && !ps))) {
    readExpansion(st, w(), addSub, nested);
    return;
  }
  if (cmdD && (c === '%' || c === '!')) {
    readCmdVar(st, w());
    return;
  }
  const ww = w();
  // a run of characters with no meaning in any of the three syntaxes, taken at once (keeps long words linear and fast)
  PLAIN.lastIndex = st.i;
  const run = PLAIN.exec(s);
  if (run && run[0].length > 1) {
    ww.text += run[0];
    st.i += run[0].length;
    return;
  }
  if (!cmdD && (c === '*' || c === '?' || c === '[') && !ps) ww.dynamic = true;
  if (c === '~' && ww.text === '' && !ps && !cmdD) ww.dynamic = true;
  ww.text += c;
  st.i++;
}

const PLAIN = /[A-Za-z0-9_\-./:,=+]+/y;

function psEscape(c: string): string {
  return c === 'n' ? '\n' : c === 't' ? '\t' : c === '0' ? '' : c;
}

function readCmdVar(st: St, ww: Word): void {
  const { s } = st;
  const c = s[st.i];
  const end = s.indexOf(c, st.i + 1);
  if (end > st.i + 1 && end - st.i < 80 && !/[\s"]/.test(s.slice(st.i + 1, end))) {
    ww.text += s.slice(st.i, end + 1);
    ww.dynamic = true;
    st.i = end + 1;
    return;
  }
  // a for variable: %p at the prompt, %%p in a batch file, with modifiers such as %~nxp
  const fv = c === '%' ? /^%%?~?[A-Za-z]+/.exec(s.slice(st.i, st.i + 40)) : null;
  if (fv) {
    ww.text += fv[0];
    ww.dynamic = true;
    st.i += fv[0].length;
    return;
  }
  ww.text += c;
  st.i++;
}

/** $name, ${…}, $(…), $((…)), `…`, $'…' and PowerShell $env:X / $(…). Marks the word dynamic and parses command substitutions. */
function readExpansion(st: St, ww: Word, addSub: (items: Item[]) => void, nested: (close: string) => Item[]): void {
  const { s } = st;
  const ps = st.dialect === 'powershell';
  const c = s[st.i];
  if (c === '`') {
    st.i++;
    addSub(nested('`'));
    ww.text += '`…`';
    ww.dynamic = true;
    return;
  }
  const n = s[st.i + 1];
  if (n === '(' && s[st.i + 2] === '(' && !ps) {
    // arithmetic $((…))
    st.i += 3;
    skipBalanced(st, ')');
    if (s[st.i] === ')') st.i++;
    ww.text += '$((…))';
    ww.dynamic = true;
    return;
  }
  if (n === '(') {
    st.i += 2;
    addSub(nested(')'));
    ww.text += '$(…)';
    ww.dynamic = true;
    return;
  }
  if (n === '{') {
    const e = s.indexOf('}', st.i + 2);
    const v = e < 0 ? s.slice(st.i) : s.slice(st.i, e + 1);
    st.i = e < 0 ? s.length : e + 1;
    ww.text += v;
    ww.dynamic = true;
    return;
  }
  if (n === "'" && !ps) {
    // ANSI-C quoting: literal enough for our purposes
    st.i += 2;
    while (st.i < s.length && s[st.i] !== "'") {
      if (s[st.i] === '\\') st.i++;
      ww.text += s[st.i] ?? '';
      st.i++;
    }
    st.i++;
    ww.quoted = true;
    return;
  }
  const m = /^\$(?:[A-Za-z_][\w]*(?::[A-Za-z_][\w]*)?|[0-9#?@*!$-])/.exec(s.slice(st.i, st.i + 200));
  if (m) {
    ww.text += m[0];
    ww.dynamic = true;
    st.i += m[0].length;
    return;
  }
  ww.text += c;
  st.i++;
}
