import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles } from '../helpers';
import { SECRET_NAME, NOT_SECRET_NAME, isPlaceholder } from '../../util/secrets';

// env.X || "literal", env.X ?? "literal", process.env.X || "literal"
export const SEC002: Rule = {
  id: 'SEC002',
  title: 'Secret with a hardcoded fallback value',
  severity: 'high',
  category: 'secrets',
  pack: 'universal',
  docs: {
    why: 'When the secret is not set (a new environment, a preview, a typo) the code silently uses the literal, which anyone reading the code knows.',
    fix: 'Fail closed: if the secret is missing, refuse the request or stop at startup. Never fall back to a literal.',
    steps: ['Remove the literal fallback.', 'If the value is missing, return an error (500) or throw at startup.'],
    verify: 'Unset the secret locally and call the route: it must fail, not work with the fallback.',
    bad: "const secret = env.JWT_SECRET || 'dev-secret-123'",
    good: "const secret = env.JWT_SECRET; if (!secret) throw new Error('JWT_SECRET missing')",
    refs: [],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const v of model.vars) {
        scan(v.init);
      }
      for (const pr of model.props) scan(pr.value);
      function scan(e: any) {
        if (!e || e.k !== 'logic' || (e.op !== '||' && e.op !== '??')) return;
        const [l, r] = e.parts ?? [];
        if (!l || !r) return;
        const name = (l.name ?? l.text).split('.').pop() ?? '';
        if (!/^(c\.)?env\.|^process\.env\.|^context\.env\.|^import\.meta\.env\./.test(l.text)) return;
        if (!SECRET_NAME.test(name) || NOT_SECRET_NAME.test(name)) return;
        if (r.k !== 'str' && r.k !== 'tpl') return;
        const val = r.value ?? '';
        if (!val || val.length < 4 || (isPlaceholder(val) && !/^(secret|password|changeme|dev|test)/i.test(val)))
          return;
        out.push({
          rule: 'SEC002',
          project: p.root,
          file,
          line: e.line,
          evidence: `${l.text} ${e.op} [REDACTED:fallback]`,
          anchor: `${l.text}${e.op}`,
          status: 'confirmed',
        });
      }
    }
    return out;
  },
};
