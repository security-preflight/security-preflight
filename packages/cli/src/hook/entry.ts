// dist/hook.mjs: the small entry point hooks call (absolute path to a copied runtime, never npx).
import { runHookProcess } from './main';

void runHookProcess(process.argv.slice(2));
