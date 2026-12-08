// Adapters: parse a harness's JSON into a gate event, render the decision in the harness's own format.
// A pass never produces an allow or approve answer: it produces no output at all.
//
// Claude Code (https://code.claude.com/docs/en/hooks): PreToolUse stdin has session_id, cwd, permission_mode,
// hook_event_name, tool_name, tool_input. Output hookSpecificOutput.permissionDecision deny (reason to the model) or ask
// (reason to the person), additionalContext (to the model), top-level systemMessage (to the person).
// Cursor (cursor.com/docs/hooks, served from docs.grok.com/build/agents-window/hooks):
// beforeShellExecution { command, cwd } -> { permission, user_message, agent_message }; sessionStart -> { additional_context }.
import type { Dialect, GateDecision, GateEvent } from '../../../core/src/gate/types';

export interface Rendered {
  stdout: string;
  stderr: string;
  exitCode: number;
}
const NONE: Rendered = { stdout: '', stderr: '', exitCode: 0 };

const MAX_TEXTS = 8 * 1024 * 1024;
/** Added only where the harness really asks the person. */
export const ASKED = 'The developer was asked to approve.';

function strings(v: unknown, out: string[], budget = { n: MAX_TEXTS }, depth = 0): string[] {
  if (depth > 6 || budget.n <= 0) return out;
  if (typeof v === 'string') {
    out.push(v.slice(0, budget.n));
    budget.n -= v.length;
  } else if (Array.isArray(v)) for (const x of v) strings(x, out, budget, depth + 1);
  else if (v && typeof v === 'object')
    for (const [k, x] of Object.entries(v))
      if (k !== 'old_string' && k !== 'old_source') strings(x, out, budget, depth + 1);
  return out;
}

// ---------- Claude Code ----------

export interface ClaudeInput {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: any;
  cwd?: string;
  permission_mode?: string;
  session_id?: string;
  source?: string;
}

export function claudeEvent(j: ClaudeInput): GateEvent | null {
  const cwd = typeof j.cwd === 'string' ? j.cwd : process.cwd();
  const session = typeof j.session_id === 'string' ? j.session_id : undefined;
  const mode = typeof j.permission_mode === 'string' ? j.permission_mode : undefined;
  if (j.hook_event_name === 'SessionStart') return { event: 'session_start', cwd, source: j.source, session };
  if (j.hook_event_name !== 'PreToolUse') return null;
  const ti = j.tool_input && typeof j.tool_input === 'object' ? j.tool_input : {};
  if (typeof ti.command === 'string') {
    const dialect: Dialect = j.tool_name === 'PowerShell' ? 'powershell' : 'posix';
    return { event: 'before_shell', command: ti.command, cwd, dialect, session, mode };
  }
  if (j.tool_name === 'Write')
    return {
      event: 'before_write',
      file: String(ti.file_path ?? ''),
      texts: [String(ti.content ?? '')],
      cwd,
      session,
      mode,
      whole: true,
    };
  if (j.tool_name === 'Edit')
    return {
      event: 'before_write',
      file: String(ti.file_path ?? ''),
      texts: [String(ti.new_string ?? '')],
      oldTexts: [String(ti.old_string ?? '')],
      cwd,
      session,
      mode,
    };
  // other edit tools (NotebookEdit and any not documented): every string value of the input except the old text
  const file = ti.file_path ?? ti.notebook_path ?? ti.path;
  if (typeof file === 'string')
    return {
      event: 'before_write',
      file,
      texts: strings(ti, []).filter(s => s !== file),
      oldTexts: [ti.old_string, ti.old_source].filter((x): x is string => typeof x === 'string'),
      cwd,
      session,
      mode,
    };
  return null;
}

export function claudeRender(d: GateDecision, ev: GateEvent): Rendered {
  if (d.decision === 'pass') return NONE;
  const pre = ev.event === 'before_shell' || ev.event === 'before_write';
  if (ev.event === 'session_start') {
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: d.agent_message },
      }),
      stderr: '',
      exitCode: 0,
    };
  }
  if (!pre) return NONE;
  if (d.decision === 'note')
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: d.agent_message },
      }),
      stderr: '',
      exitCode: 0,
    };
  const decision = d.decision;
  // In bypassPermissions the documented mode skips prompts that are not on its "never auto-approved" list, and dontAsk
  // denies every prompt: the person cannot be asked, so the gate denies and tells the agent to ask.
  const mode = ev.mode;
  if (decision === 'ask' && (mode === 'bypassPermissions' || mode === 'dontAsk')) {
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: `${d.agent_message}\nThis requires the developer's approval, and this session cannot ask (${mode}). Ask the developer; they can run the command themselves.`,
        },
        systemMessage: d.user_message,
      }),
      stderr: '',
      exitCode: 0,
    };
  }
  if (decision === 'ask')
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: d.user_message,
          additionalContext: `${d.agent_message}\n${ASKED}`,
        },
      }),
      stderr: '',
      exitCode: 0,
    };
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: d.agent_message,
      },
      systemMessage: d.user_message,
    }),
    stderr: '',
    exitCode: 0,
  };
}

// ---------- Cursor ----------

export interface CursorInput {
  hook_event_name?: string;
  command?: string;
  cwd?: string;
  workspace_roots?: string[];
  conversation_id?: string;
  session_id?: string;
}

export function cursorEvent(j: CursorInput, eventArg?: string): GateEvent | null {
  const name = j.hook_event_name ?? eventArg;
  const roots = Array.isArray(j.workspace_roots) ? j.workspace_roots.filter(r => typeof r === 'string') : [];
  const cwd =
    typeof j.cwd === 'string' && j.cwd ? j.cwd : (roots[0] ?? process.env.CURSOR_PROJECT_DIR ?? process.cwd());
  const session = j.conversation_id ?? j.session_id;
  if (name === 'beforeShellExecution' && typeof j.command === 'string')
    return { event: 'before_shell', command: j.command, cwd, dialect: 'posix', session };
  if (name === 'sessionStart') return { event: 'session_start', cwd, session };
  return null;
}

export function cursorRender(d: GateDecision, ev: GateEvent): Rendered {
  if (d.decision === 'pass') return NONE;
  if (ev.event === 'session_start')
    return { stdout: JSON.stringify({ additional_context: d.agent_message }), stderr: '', exitCode: 0 };
  // beforeShellExecution has no context-only answer, and the gate never answers allow: a note is not shown in Cursor
  if (d.decision === 'note') return NONE;
  // beforeShellExecution enforces ask (the documented permission field); it is the only event the gate answers in Cursor
  return {
    stdout: JSON.stringify({
      permission: d.decision,
      user_message: d.user_message,
      agent_message: d.decision === 'ask' ? `${d.agent_message}\n${ASKED}` : d.agent_message,
    }),
    stderr: '',
    exitCode: 0,
  };
}

// ---------- generic ----------

export interface GenericInput {
  event?: string;
  command?: string;
  cwd?: string;
  file?: string;
  texts?: unknown;
  old_texts?: unknown;
  whole?: unknown;
  dialect?: string;
  session?: string;
}

export function genericEvent(j: GenericInput): GateEvent | null {
  const cwd = typeof j.cwd === 'string' && j.cwd ? j.cwd : process.cwd();
  const dialect: Dialect | undefined =
    j.dialect === 'powershell' || j.dialect === 'cmd' || j.dialect === 'posix' ? j.dialect : undefined;
  if (j.event === 'before_shell' && typeof j.command === 'string')
    return { event: 'before_shell', command: j.command, cwd, dialect, session: j.session };
  if (j.event === 'before_write' && typeof j.file === 'string')
    return {
      event: 'before_write',
      file: j.file,
      texts: Array.isArray(j.texts) ? j.texts.filter((t): t is string => typeof t === 'string') : [],
      ...(Array.isArray(j.old_texts)
        ? { oldTexts: j.old_texts.filter((t): t is string => typeof t === 'string') }
        : {}),
      ...(j.whole === true ? { whole: true } : {}),
      cwd,
      session: j.session,
    };
  if (j.event === 'session_start') return { event: 'session_start', cwd, session: j.session };
  return null;
}

export function genericRender(d: GateDecision): Rendered {
  return { stdout: JSON.stringify(d), stderr: '', exitCode: d.decision === 'deny' ? 2 : d.decision === 'ask' ? 3 : 0 };
}

// ---------- git ----------

export function gitRender(d: GateDecision): Rendered {
  if (d.decision === 'pass') return NONE;
  const text = d.agent_message + '\n';
  // deny = exit 1; there is nobody to ask, so ask and note are printed notices (weakening is turned into deny upstream)
  return { stdout: '', stderr: text, exitCode: d.decision === 'deny' ? 1 : 0 };
}

export function parsePrePush(
  stdin: string,
): Array<{ localRef: string; localSha: string; remoteRef: string; remoteSha: string }> {
  const out: Array<{ localRef: string; localSha: string; remoteRef: string; remoteSha: string }> = [];
  for (const line of stdin.split(/\r?\n/)) {
    const p = line.trim().split(/\s+/);
    if (p.length === 4) out.push({ localRef: p[0], localSha: p[1], remoteRef: p[2], remoteSha: p[3] });
  }
  return out.slice(0, 200);
}
