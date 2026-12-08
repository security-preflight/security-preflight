// Neutral code model. Rules read these structures; they never touch parser node types.

export type ExprKind =
  | 'str'
  | 'tpl'
  | 'num'
  | 'bool'
  | 'null'
  | 'regex'
  | 'id'
  | 'mem'
  | 'call'
  | 'new'
  | 'bin'
  | 'logic'
  | 'obj'
  | 'arr'
  | 'fn'
  | 'await'
  | 'cond'
  | 'unary'
  | 'assign'
  | 'spread'
  | 'other';

export interface Expr {
  k: ExprKind;
  /** Source text, capped. */
  text: string;
  /** String value for 'str'; for 'tpl' the static text with ${} holes. */
  value?: string;
  /** Identifier name ('id'), dotted member path ('mem'), dotted callee ('call', 'new'). */
  name?: string;
  /** Sub expressions: template holes, operands, call arguments, array elements, object values. */
  parts?: Expr[];
  /** Object literal keys, parallel to parts for 'obj'. */
  keys?: string[];
  op?: string;
  /** For 'fn': the function id. */
  fnId?: number;
  /** Identifiers referenced anywhere inside (capped). */
  ids: string[];
  start: number;
  end: number;
  line: number;
}

export interface FnInfo {
  id: number;
  /** Declared name, variable name, property key or '' for anonymous. */
  name: string;
  params: string[];
  /** Names bound by destructured params, e.g. ({ request, env }) */
  paramNames: string[];
  start: number;
  end: number;
  line: number;
  endLine: number;
  parent: number;
  async: boolean;
  /** Opaque handle for the surface extractor (the parser node). */
  node: unknown;
}

export interface CallSite {
  callee: string;
  args: Expr[];
  line: number;
  endLine: number;
  start: number;
  end: number;
  fnId: number;
  /** How the result is used. */
  use: 'stmt' | 'return' | 'var' | 'test' | 'arg' | 'other';
  text: string;
}

export interface VarInfo {
  name: string;
  fnId: number;
  init: Expr | null;
  /** For destructuring: the property key taken from init. */
  key?: string;
  kind: 'const' | 'let' | 'var' | 'param' | 'assign' | 'append';
  line: number;
  start: number;
}

export interface CompareInfo {
  op: string;
  left: Expr;
  right: Expr;
  line: number;
  fnId: number;
  start: number;
  end: number;
}

export interface ImportInfo {
  source: string;
  specifiers: Array<{ imported: string; local: string }>;
  line: number;
  kind: 'import' | 'reexport' | 'dynamic' | 'require';
}

export interface ExportInfo {
  exported: string;
  local: string | null;
  fnId?: number;
  expr?: Expr;
  line: number;
}

export interface ReturnInfo {
  fnId: number;
  expr: Expr | null;
  line: number;
  start: number;
}
export interface ThrowInfo {
  fnId: number;
  expr: Expr | null;
  line: number;
  start: number;
}

export interface CommentInfo {
  line: number;
  endLine: number;
  text: string;
}

export interface FileModel {
  path: string;
  parsed: boolean;
  parseError?: string;
  functions: FnInfo[];
  calls: CallSite[];
  vars: VarInfo[];
  compares: CompareInfo[];
  imports: ImportInfo[];
  exports: ExportInfo[];
  returns: ReturnInfo[];
  throws: ThrowInfo[];
  comments: CommentInfo[];
  /** Object literal properties: key and value, e.g. headers: { 'Access-Control-Allow-Origin': '*' } */
  props: Array<{ key: string; value: Expr; line: number; fnId: number }>;
  /** Parser AST (internal to code/ and surface/). */
  ast: unknown;
}
