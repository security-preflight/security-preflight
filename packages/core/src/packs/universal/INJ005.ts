import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const SHELL = /^(exec|execSync|spawn|spawnSync|execFile|execFileSync|child_process\.\w+|cp\.\w+|Bun\.spawn|Deno\.run)$/;
const FS =
  /^(fs\.|fsp\.|fs\.promises\.)?(readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rm|rmSync|readdir|appendFile|open|sendFile|res\.sendFile|res\.download)$/;

export const INJ005: Rule = {
  id: 'INJ005',
  title: 'Shell command or file path built from request input',
  severity: 'high',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: "Request text in a shell command runs the attacker's commands on your server. In a file path it reads or overwrites files outside the intended folder (../).",
    fix: 'Never pass request text to a shell. Use execFile with a fixed program and an argument list, and for files resolve the path and check it stays inside the base folder.',
    verify: 'Send ../../etc/passwd or ; id as the value: the server refuses it.',
    bad: 'exec(`convert ${req.query.file} out.png`)',
    good: "execFile('convert', [safeName, 'out.png'])",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html'],
  },
  review: {
    question: 'Does request text reach this command or path without a strict check?',
    confirm_if: 'request input reaches it unchanged or with only light changes',
    dismiss_if: 'the value is validated against a fixed pattern or list',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        const shell = SHELL.test(c.callee);
        if (!shell && !FS.test(c.callee)) continue;
        if (!c.args.length || !c.args.slice(0, 2).some(a => classify(model, a, c.fnId) === 'tainted')) continue;
        out.push({
          rule: 'INJ005',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: c.callee,
          status: 'needs_review',
          title: shell ? 'Shell command built from request input' : 'File path built from request input',
        });
      }
    }
    return out;
  },
};
