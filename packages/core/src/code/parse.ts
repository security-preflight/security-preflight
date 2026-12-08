// Parser facade over @babel/parser. Builds the neutral FileModel in one walk.
import { parse as babelParse } from '@babel/parser';
import type {
  CallSite,
  CommentInfo,
  CompareInfo,
  ExportInfo,
  Expr,
  FileModel,
  FnInfo,
  ImportInfo,
  ReturnInfo,
  ThrowInfo,
  VarInfo,
} from './model';

type N = any;

export const TEXT_CAP = 400;
const IDS_CAP = 40;
const SKIP_KEYS = new Set([
  'loc',
  'start',
  'end',
  'leadingComments',
  'trailingComments',
  'innerComments',
  'extra',
  'range',
  'comments',
  'tokens',
  'typeAnnotation',
  'returnType',
  'typeParameters',
  'superTypeParameters',
  'decorators',
]);

// Child keys per node type: much faster than for-in over every node, and type-only TS nodes are skipped.
const VISITOR: Record<string, string[]> = {
  Program: ['body'],
  ExpressionStatement: ['expression'],
  BlockStatement: ['body'],
  VariableDeclaration: ['declarations'],
  VariableDeclarator: ['id', 'init'],
  CallExpression: ['callee', 'arguments'],
  OptionalCallExpression: ['callee', 'arguments'],
  MemberExpression: ['object', 'property'],
  OptionalMemberExpression: ['object', 'property'],
  Identifier: [],
  StringLiteral: [],
  NumericLiteral: [],
  BooleanLiteral: [],
  NullLiteral: [],
  RegExpLiteral: [],
  BigIntLiteral: [],
  TemplateElement: [],
  ThisExpression: [],
  Super: [],
  BreakStatement: [],
  ContinueStatement: [],
  EmptyStatement: [],
  DebuggerStatement: [],
  JSXText: [],
  Import: [],
  PrivateName: [],
  DirectiveLiteral: [],
  Directive: [],
  TemplateLiteral: ['quasis', 'expressions'],
  ObjectExpression: ['properties'],
  ObjectProperty: ['key', 'value'],
  ArrayExpression: ['elements'],
  ArrowFunctionExpression: ['params', 'body'],
  FunctionExpression: ['id', 'params', 'body'],
  FunctionDeclaration: ['id', 'params', 'body'],
  ReturnStatement: ['argument'],
  IfStatement: ['test', 'consequent', 'alternate'],
  BinaryExpression: ['left', 'right'],
  LogicalExpression: ['left', 'right'],
  AssignmentExpression: ['left', 'right'],
  AwaitExpression: ['argument'],
  YieldExpression: ['argument'],
  ConditionalExpression: ['test', 'consequent', 'alternate'],
  UnaryExpression: ['argument'],
  UpdateExpression: ['argument'],
  NewExpression: ['callee', 'arguments'],
  SpreadElement: ['argument'],
  RestElement: ['argument'],
  ObjectPattern: ['properties'],
  ArrayPattern: ['elements'],
  AssignmentPattern: ['left', 'right'],
  ThrowStatement: ['argument'],
  TryStatement: ['block', 'handler', 'finalizer'],
  CatchClause: ['param', 'body'],
  ForOfStatement: ['left', 'right', 'body'],
  ForInStatement: ['left', 'right', 'body'],
  ForStatement: ['init', 'test', 'update', 'body'],
  WhileStatement: ['test', 'body'],
  DoWhileStatement: ['body', 'test'],
  SwitchStatement: ['discriminant', 'cases'],
  SwitchCase: ['test', 'consequent'],
  TaggedTemplateExpression: ['tag', 'quasi'],
  ImportDeclaration: ['specifiers', 'source'],
  ImportSpecifier: [],
  ImportDefaultSpecifier: [],
  ImportNamespaceSpecifier: [],
  ExportNamedDeclaration: ['declaration', 'specifiers', 'source'],
  ExportSpecifier: [],
  ExportDefaultDeclaration: ['declaration'],
  ExportAllDeclaration: ['source'],
  ObjectMethod: ['key', 'params', 'body'],
  ClassMethod: ['key', 'params', 'body'],
  ClassPrivateMethod: ['key', 'params', 'body'],
  ClassDeclaration: ['id', 'superClass', 'body'],
  ClassExpression: ['id', 'superClass', 'body'],
  ClassBody: ['body'],
  ClassProperty: ['key', 'value'],
  ClassPrivateProperty: ['key', 'value'],
  StaticBlock: ['body'],
  SequenceExpression: ['expressions'],
  ParenthesizedExpression: ['expression'],
  LabeledStatement: ['body'],
  WithStatement: ['object', 'body'],
  JSXElement: ['openingElement', 'children', 'closingElement'],
  JSXOpeningElement: ['name', 'attributes'],
  JSXClosingElement: [],
  JSXAttribute: ['name', 'value'],
  JSXExpressionContainer: ['expression'],
  JSXFragment: ['children'],
  JSXOpeningFragment: [],
  JSXClosingFragment: [],
  JSXSpreadAttribute: ['argument'],
  JSXIdentifier: [],
  JSXMemberExpression: [],
  JSXEmptyExpression: [],
  TSAsExpression: ['expression'],
  TSSatisfiesExpression: ['expression'],
  TSNonNullExpression: ['expression'],
  TSTypeAssertion: ['expression'],
  TSParameterProperty: ['parameter'],
  TSExportAssignment: ['expression'],
  TSModuleDeclaration: ['body'],
  TSModuleBlock: ['body'],
  TSDeclareFunction: [],
  TSEnumDeclaration: [],
  TSInterfaceDeclaration: [],
  TSTypeAliasDeclaration: [],
  TSImportEqualsDeclaration: [],
  TSDeclareMethod: [],
  TSAbstractMethodDefinition: [],
  TSIndexSignature: [],
};

export function childKeys(n: N): string[] {
  const v = VISITOR[n.type];
  if (v) return v;
  if (n.type.startsWith('TS')) return [];
  const ks: string[] = [];
  for (const k in n) if (!SKIP_KEYS.has(k)) ks.push(k);
  return ks;
}

function pluginsFor(path: string): any[][] {
  const p = path.toLowerCase();
  if (p.endsWith('.tsx')) return [['typescript', 'jsx']];
  if (p.endsWith('.ts') || p.endsWith('.mts') || p.endsWith('.cts')) return [['typescript'], ['typescript', 'jsx']];
  return [['jsx'], ['typescript', 'jsx'], []];
}

export function parseAst(path: string, src: string): { ast: N | null; error?: string } {
  let lastErr = '';
  // A strict parse is about twice as fast; error recovery is the fallback for broken files.
  const attempts: Array<[any[], boolean]> = [];
  for (const p of pluginsFor(path)) attempts.push([p, false]);
  for (const p of pluginsFor(path)) attempts.push([p, true]);
  for (const [plugins, errorRecovery] of attempts) {
    try {
      const ast = babelParse(src, {
        sourceType: 'unambiguous',
        errorRecovery,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true,
        allowUndeclaredExports: true,
        allowSuperOutsideMethod: true,
        plugins: [...plugins, 'decorators-legacy', 'importAttributes'] as any,
      });
      return { ast };
    } catch (e: any) {
      lastErr = String(e?.message || e).slice(0, 200);
    }
  }
  return { ast: null, error: lastErr };
}

/** Dotted name of a member/call chain: env.DB.prepare().bind().run */
export function dotted(n: N, depth = 0): string {
  if (!n || depth > 12) return '?';
  switch (n.type) {
    case 'Identifier':
      return n.name;
    case 'ThisExpression':
      return 'this';
    case 'Super':
      return 'super';
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const obj = dotted(n.object, depth + 1);
      if (n.computed) {
        if (n.property.type === 'StringLiteral') return `${obj}.${n.property.value}`;
        return `${obj}[]`;
      }
      return `${obj}.${n.property.name ?? n.property.value ?? '?'}`;
    }
    case 'CallExpression':
    case 'OptionalCallExpression':
      return `${dotted(n.callee, depth + 1)}()`;
    case 'NewExpression':
      return `new ${dotted(n.callee, depth + 1)}()`;
    case 'AwaitExpression':
      return dotted(n.argument, depth + 1);
    case 'TSNonNullExpression':
    case 'TSAsExpression':
    case 'TSSatisfiesExpression':
    case 'TypeCastExpression':
    case 'ParenthesizedExpression':
      return dotted(n.expression, depth + 1);
    default:
      return '?';
  }
}

export function unwrap(n: N): N {
  while (
    n &&
    (n.type === 'TSAsExpression' ||
      n.type === 'TSNonNullExpression' ||
      n.type === 'TSSatisfiesExpression' ||
      n.type === 'ParenthesizedExpression' ||
      n.type === 'TypeCastExpression' ||
      n.type === 'TSTypeAssertion')
  )
    n = n.expression;
  return n;
}

export function isFnNode(n: N): boolean {
  return (
    !!n &&
    (n.type === 'FunctionDeclaration' ||
      n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression' ||
      n.type === 'ObjectMethod' ||
      n.type === 'ClassMethod' ||
      n.type === 'ClassPrivateMethod')
  );
}

export function propKey(n: N): string | null {
  if (!n) return null;
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'StringLiteral') return n.value;
  if (n.type === 'NumericLiteral') return String(n.value);
  if (n.type === 'PrivateName') return '#' + (n.id?.name ?? '');
  return null;
}

export function patternNames(p: N, out: string[] = []): string[] {
  if (!p) return out;
  switch (p.type) {
    case 'Identifier':
      out.push(p.name);
      break;
    case 'ObjectPattern':
      for (const pr of p.properties) {
        if (pr.type === 'RestElement') patternNames(pr.argument, out);
        else patternNames(pr.value, out);
      }
      break;
    case 'ArrayPattern':
      for (const el of p.elements) patternNames(el, out);
      break;
    case 'AssignmentPattern':
      patternNames(p.left, out);
      break;
    case 'RestElement':
      patternNames(p.argument, out);
      break;
    case 'TSParameterProperty':
      patternNames(p.parameter, out);
      break;
  }
  return out;
}

export class ExprBuilder {
  constructor(
    private src: string,
    private lineOf: (pos: number) => number,
  ) {}
  fnIdOf: (n: N) => number | undefined = () => undefined;

  text(n: N): string {
    const t = this.src.slice(n.start, Math.min(n.end, n.start + TEXT_CAP));
    return n.end - n.start > TEXT_CAP ? t + '…' : t;
  }

  collectIds(n: N, out: Set<string>, depth = 0): void {
    if (!n || out.size >= IDS_CAP || depth > 30) return;
    if (n.type === 'Identifier') {
      out.add(n.name);
      return;
    }
    if (isFnNode(n)) return;
    for (const k of childKeys(n)) {
      const v = n[k];
      if (
        k === 'property' &&
        n.type &&
        (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') &&
        !n.computed
      )
        continue;
      if (k === 'key' && n.type === 'ObjectProperty' && !n.computed) continue;
      if (Array.isArray(v)) {
        for (const c of v) if (c && typeof c.type === 'string') this.collectIds(c, out, depth + 1);
      } else if (v && typeof v.type === 'string') this.collectIds(v, out, depth + 1);
    }
  }

  build(n0: N, depth = 0): Expr {
    const n = unwrap(n0);
    const base = (k: Expr['k']): Expr => {
      const ids = new Set<string>();
      if (n.type !== 'Identifier') this.collectIds(n, ids);
      else ids.add(n.name);
      return { k, text: this.text(n), ids: [...ids], start: n.start, end: n.end, line: this.lineOf(n.start) };
    };
    if (!n) return { k: 'other', text: '', ids: [], start: 0, end: 0, line: 0 };
    const deep = depth < 4;
    switch (n.type) {
      case 'StringLiteral':
        return { ...base('str'), value: n.value };
      case 'NumericLiteral':
        return { ...base('num'), value: String(n.value) };
      case 'BooleanLiteral':
        return { ...base('bool'), value: String(n.value) };
      case 'NullLiteral':
        return base('null');
      case 'RegExpLiteral':
        return { ...base('regex'), value: n.pattern };
      case 'Identifier':
        return { ...base('id'), name: n.name };
      case 'TemplateLiteral': {
        let value = '';
        n.quasis.forEach((q: N, i: number) => {
          value += q.value.cooked ?? q.value.raw;
          if (i < n.expressions.length) value += '${}';
        });
        return { ...base('tpl'), value, parts: deep ? n.expressions.map((e: N) => this.build(e, depth + 1)) : [] };
      }
      case 'TaggedTemplateExpression':
        return { ...base('call'), name: dotted(n.tag) + '``', parts: deep ? [this.build(n.quasi, depth + 1)] : [] };
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        return { ...base('mem'), name: dotted(n) };
      case 'CallExpression':
      case 'OptionalCallExpression':
        return {
          ...base('call'),
          name: dotted(n.callee),
          parts: deep ? n.arguments.map((a: N) => this.build(a, depth + 1)) : [],
        };
      case 'NewExpression':
        return {
          ...base('new'),
          name: dotted(n.callee),
          parts: deep ? (n.arguments || []).map((a: N) => this.build(a, depth + 1)) : [],
        };
      case 'BinaryExpression':
        return {
          ...base('bin'),
          op: n.operator,
          parts: deep ? [this.build(n.left, depth + 1), this.build(n.right, depth + 1)] : [],
        };
      case 'LogicalExpression':
        return {
          ...base('logic'),
          op: n.operator,
          parts: deep ? [this.build(n.left, depth + 1), this.build(n.right, depth + 1)] : [],
        };
      case 'ConditionalExpression':
        return {
          ...base('cond'),
          parts: deep
            ? [this.build(n.test, depth + 1), this.build(n.consequent, depth + 1), this.build(n.alternate, depth + 1)]
            : [],
        };
      case 'AwaitExpression': {
        const inner = this.build(n.argument, depth);
        return {
          ...inner,
          k: inner.k === 'call' ? 'call' : 'await',
          text: this.text(n),
          start: n.start,
          end: n.end,
          parts: inner.k === 'call' ? inner.parts : [inner],
        };
      }
      case 'UnaryExpression':
        return { ...base('unary'), op: n.operator, parts: deep ? [this.build(n.argument, depth + 1)] : [] };
      case 'ObjectExpression': {
        const keys: string[] = [];
        const parts: Expr[] = [];
        if (deep)
          for (const p of n.properties) {
            if (p.type === 'SpreadElement') {
              keys.push('...');
              parts.push(this.build(p.argument, depth + 1));
            } else if (p.type === 'ObjectProperty') {
              keys.push(propKey(p.key) ?? '[]');
              parts.push(this.build(p.value, depth + 1));
            } else if (p.type === 'ObjectMethod') {
              keys.push(propKey(p.key) ?? '[]');
              parts.push({
                k: 'fn',
                text: '',
                ids: [],
                start: p.start,
                end: p.end,
                line: this.lineOf(p.start),
                fnId: this.fnIdOf(p),
              });
            }
          }
        return { ...base('obj'), keys, parts };
      }
      case 'ArrayExpression':
        return {
          ...base('arr'),
          parts: deep ? n.elements.filter(Boolean).map((e: N) => this.build(e, depth + 1)) : [],
        };
      case 'SpreadElement':
        return { ...base('spread'), parts: deep ? [this.build(n.argument, depth + 1)] : [] };
      case 'AssignmentExpression':
        return { ...base('assign'), op: n.operator, parts: deep ? [this.build(n.right, depth + 1)] : [] };
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return { ...base('fn'), fnId: this.fnIdOf(n) };
      default:
        return base('other');
    }
  }
}

export function lineIndex(src: string): (pos: number) => number {
  const starts: number[] = [0];
  for (let i = 0; i < src.length; i++) if (src.charCodeAt(i) === 10) starts.push(i + 1);
  return (pos: number) => {
    let lo = 0,
      hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** Generic pre-order walk with parent stack. Return false from enter to skip children. */
export function walk(
  root: N,
  enter: (n: N, parent: N | null, stack: N[]) => boolean | void,
  leave?: (n: N) => void,
): void {
  const stack: N[] = [];
  const visit = (n: N, parent: N | null) => {
    if (enter(n, parent, stack) === false) return;
    stack.push(n);
    for (const k of childKeys(n)) {
      const v = n[k];
      if (Array.isArray(v)) {
        for (const c of v) if (c && typeof c.type === 'string') visit(c, n);
      } else if (v && typeof v === 'object' && typeof v.type === 'string') visit(v, n);
    }
    stack.pop();
    leave?.(n);
  };
  visit(root, null);
}

function fnName(n: N, parent: N | null): string {
  if (n.id?.name) return n.id.name;
  if (n.type === 'ObjectMethod' || n.type === 'ClassMethod') return propKey(n.key) ?? '';
  if (!parent) return '';
  if (parent.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') return parent.id.name;
  if (parent.type === 'ObjectProperty') return propKey(parent.key) ?? '';
  if (parent.type === 'AssignmentExpression') return dotted(parent.left);
  if (parent.type === 'ClassProperty') return propKey(parent.key) ?? '';
  if (parent.type === 'ExportDefaultDeclaration') return 'default';
  return '';
}

export function buildModel(path: string, src: string): FileModel {
  const model: FileModel = {
    path,
    parsed: false,
    functions: [],
    calls: [],
    vars: [],
    compares: [],
    imports: [],
    exports: [],
    returns: [],
    throws: [],
    comments: [],
    props: [],
    ast: null,
  };
  const { ast, error } = parseAst(path, src);
  if (!ast) {
    model.parseError = error;
    return model;
  }
  model.parsed = true;
  model.ast = ast;
  const lineOf = lineIndex(src);
  const eb = new ExprBuilder(src, lineOf);
  const fnIds = new Map<N, number>();
  eb.fnIdOf = (n: N) => fnIds.get(n);

  // Pass 1: functions get ids so expressions can reference them.
  walk(ast.program, (n, parent) => {
    if (isFnNode(n)) {
      const id = model.functions.length + 1;
      fnIds.set(n, id);
      const params: string[] = [];
      const paramNames: string[] = [];
      for (const p of n.params || []) {
        const pp = p.type === 'TSParameterProperty' ? p.parameter : p;
        params.push(
          pp.type === 'Identifier'
            ? pp.name
            : pp.type === 'AssignmentPattern' && pp.left.type === 'Identifier'
              ? pp.left.name
              : '',
        );
        patternNames(pp, paramNames);
      }
      model.functions.push({
        id,
        name: fnName(n, parent),
        params,
        paramNames,
        start: n.start,
        end: n.end,
        line: lineOf(n.start),
        endLine: lineOf(n.end),
        parent: 0,
        async: !!n.async,
        node: n,
      });
    }
  });

  for (const c of ast.comments || []) {
    model.comments.push({ line: lineOf(c.start), endLine: lineOf(c.end), text: c.value });
  }

  // Pass 2: everything else, tracking the enclosing function.
  const fnStack: number[] = [0];
  walk(
    ast.program,
    (n, parent, stack) => {
      const fnId = fnStack[fnStack.length - 1];
      if (isFnNode(n)) {
        const id = fnIds.get(n)!;
        model.functions[id - 1].parent = fnId;
        fnStack.push(id);
        for (const p of n.params || []) {
          const pp = p.type === 'TSParameterProperty' ? p.parameter : p;
          for (const name of patternNames(pp))
            model.vars.push({ name, fnId: id, init: null, kind: 'param', line: lineOf(pp.start), start: pp.start });
        }
        return;
      }
      switch (n.type) {
        case 'CallExpression':
        case 'OptionalCallExpression': {
          const callee = dotted(n.callee);
          let use: CallSite['use'] = 'other';
          let child = n;
          let i = stack.length - 1;
          let p = stack[i];
          while (
            p &&
            (p.type === 'AwaitExpression' ||
              p.type === 'TSAsExpression' ||
              p.type === 'TSNonNullExpression' ||
              p.type === 'ParenthesizedExpression')
          ) {
            child = p;
            i--;
            p = stack[i];
          }
          if (p?.type === 'ExpressionStatement') use = 'stmt';
          if (p?.type === 'ReturnStatement' || (p?.type === 'ArrowFunctionExpression' && p.body === child))
            use = 'return';
          if (p?.type === 'VariableDeclarator') use = 'var';
          if (
            p?.type === 'IfStatement' ||
            p?.type === 'UnaryExpression' ||
            p?.type === 'LogicalExpression' ||
            p?.type === 'ConditionalExpression'
          )
            use = 'test';
          if (p?.type === 'CallExpression' && p.callee !== child) use = 'arg';
          // dynamic import / require
          if (n.callee.type === 'Import' && n.arguments[0]?.type === 'StringLiteral')
            model.imports.push({
              source: n.arguments[0].value,
              specifiers: [],
              line: lineOf(n.start),
              kind: 'dynamic',
            });
          if (callee === 'require' && n.arguments[0]?.type === 'StringLiteral')
            model.imports.push({
              source: n.arguments[0].value,
              specifiers: [],
              line: lineOf(n.start),
              kind: 'require',
            });
          model.calls.push({
            callee,
            args: n.arguments.map((a: N) => eb.build(a)),
            line: lineOf(n.start),
            endLine: lineOf(n.end),
            start: n.start,
            end: n.end,
            fnId,
            use,
            text: eb.text(n),
          });
          break;
        }
        case 'NewExpression': {
          model.calls.push({
            callee: 'new ' + dotted(n.callee),
            args: (n.arguments || []).map((a: N) => eb.build(a)),
            line: lineOf(n.start),
            endLine: lineOf(n.end),
            start: n.start,
            end: n.end,
            fnId,
            use: 'other',
            text: eb.text(n),
          });
          break;
        }
        case 'TaggedTemplateExpression': {
          model.calls.push({
            callee: dotted(n.tag) + '``',
            args: [eb.build(n.quasi)],
            line: lineOf(n.start),
            endLine: lineOf(n.end),
            start: n.start,
            end: n.end,
            fnId,
            use: 'other',
            text: eb.text(n),
          });
          break;
        }
        case 'VariableDeclarator': {
          const kind = (parent?.kind as VarInfo['kind']) || 'const';
          const gp = stack[stack.length - 2];
          const loopRight =
            !n.init && gp && (gp.type === 'ForOfStatement' || gp.type === 'ForInStatement') && gp.left === parent
              ? gp.right
              : null;
          const init = n.init ? eb.build(n.init) : loopRight ? eb.build(loopRight) : null;
          if (n.id.type === 'Identifier') {
            model.vars.push({ name: n.id.name, fnId, init, kind, line: lineOf(n.start), start: n.start });
          } else if (n.id.type === 'ObjectPattern') {
            for (const pr of n.id.properties) {
              if (pr.type === 'RestElement') {
                for (const nm of patternNames(pr.argument))
                  model.vars.push({ name: nm, fnId, init, kind, line: lineOf(n.start), start: n.start });
                continue;
              }
              const key = propKey(pr.key) ?? undefined;
              for (const nm of patternNames(pr.value))
                model.vars.push({ name: nm, fnId, init, key, kind, line: lineOf(n.start), start: n.start });
            }
          } else {
            for (const nm of patternNames(n.id))
              model.vars.push({ name: nm, fnId, init, kind, line: lineOf(n.start), start: n.start });
          }
          break;
        }
        case 'AssignmentExpression': {
          const left = unwrap(n.left);
          const name = left.type === 'Identifier' ? left.name : left.type === 'MemberExpression' ? dotted(left) : null;
          if (name)
            model.vars.push({
              name,
              fnId,
              init: eb.build(n.right),
              kind: n.operator === '=' ? 'assign' : 'append',
              line: lineOf(n.start),
              start: n.start,
            });
          break;
        }
        case 'BinaryExpression': {
          if (['==', '===', '!=', '!=='].includes(n.operator)) {
            model.compares.push({
              op: n.operator,
              left: eb.build(n.left),
              right: eb.build(n.right),
              line: lineOf(n.start),
              fnId,
              start: n.start,
              end: n.end,
            });
          }
          break;
        }
        case 'ImportDeclaration': {
          model.imports.push({
            source: n.source.value,
            line: lineOf(n.start),
            kind: 'import',
            specifiers: n.specifiers.map((s: N) => ({
              imported:
                s.type === 'ImportDefaultSpecifier'
                  ? 'default'
                  : s.type === 'ImportNamespaceSpecifier'
                    ? '*'
                    : (propKey(s.imported) ?? ''),
              local: s.local.name,
            })),
          });
          break;
        }
        case 'ExportNamedDeclaration': {
          if (n.source) {
            model.imports.push({
              source: n.source.value,
              line: lineOf(n.start),
              kind: 'reexport',
              specifiers: (n.specifiers || []).map((s: N) => ({
                imported: propKey(s.local) ?? '',
                local: propKey(s.exported) ?? '',
              })),
            });
            for (const s of n.specifiers || [])
              model.exports.push({ exported: propKey(s.exported) ?? '', local: null, line: lineOf(n.start) });
          } else if (n.declaration) {
            const d = n.declaration;
            if (d.type === 'FunctionDeclaration' || d.type === 'ClassDeclaration')
              model.exports.push({
                exported: d.id?.name ?? '',
                local: d.id?.name ?? null,
                fnId: fnIds.get(d),
                line: lineOf(n.start),
              });
            else if (d.type === 'VariableDeclaration')
              for (const dd of d.declarations)
                for (const nm of patternNames(dd.id))
                  model.exports.push({
                    exported: nm,
                    local: nm,
                    line: lineOf(n.start),
                    expr: dd.init ? eb.build(dd.init) : undefined,
                    fnId: dd.init ? fnIds.get(unwrap(dd.init)) : undefined,
                  });
          } else {
            for (const s of n.specifiers || [])
              model.exports.push({
                exported: propKey(s.exported) ?? '',
                local: propKey(s.local),
                line: lineOf(n.start),
              });
          }
          break;
        }
        case 'ExportAllDeclaration':
          model.imports.push({
            source: n.source.value,
            line: lineOf(n.start),
            kind: 'reexport',
            specifiers: [{ imported: '*', local: '*' }],
          });
          break;
        case 'ExportDefaultDeclaration': {
          const d = unwrap(n.declaration);
          model.exports.push({
            exported: 'default',
            local: d.type === 'Identifier' ? d.name : (d.id?.name ?? null),
            fnId: fnIds.get(d),
            expr: d.type.endsWith('Declaration') && d.type !== 'FunctionDeclaration' ? undefined : eb.build(d),
            line: lineOf(n.start),
          });
          break;
        }
        case 'ReturnStatement':
          model.returns.push({
            fnId,
            expr: n.argument ? eb.build(n.argument) : null,
            line: lineOf(n.start),
            start: n.start,
          });
          break;
        case 'ThrowStatement':
          model.throws.push({
            fnId,
            expr: n.argument ? eb.build(n.argument) : null,
            line: lineOf(n.start),
            start: n.start,
          });
          break;
        case 'ObjectProperty': {
          const key = propKey(n.key);
          if (key && parent?.type === 'ObjectExpression')
            model.props.push({ key, value: eb.build(n.value), line: lineOf(n.start), fnId });
          break;
        }
      }
    },
    n => {
      if (isFnNode(n)) fnStack.pop();
    },
  );

  // Arrow functions with expression bodies return that expression.
  for (const f of model.functions) {
    const node = f.node as N;
    if (node.type === 'ArrowFunctionExpression' && node.body.type !== 'BlockStatement') {
      model.returns.push({
        fnId: f.id,
        expr: eb.build(node.body),
        line: lineOf(node.body.start),
        start: node.body.start,
      });
    }
  }
  return model;
}

export type { FileModel };
export type {
  CommentInfo,
  CompareInfo,
  ExportInfo,
  Expr,
  FnInfo,
  ImportInfo,
  ReturnInfo,
  ThrowInfo,
  VarInfo,
  CallSite,
};
