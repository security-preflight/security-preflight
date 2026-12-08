// Worker thread entry for the ship and push gates: the scan is synchronous, so it runs here and the main thread can
// terminate it when the hard deadline fires. Dependency lookups run in the main thread at the same time:
//   worker -> main  { type: 'deps', inv, budgetMs }      main -> worker  { type: 'depsResult', data }
//   worker -> main  { ok: true, r } | { ok: false, error }
import { parentPort, workerData } from 'node:worker_threads';
import type { DepData, DepInventory } from '../../../core/src/deps/types';
import { runShip, type ShipRunInput } from './ship-run';

let waiting: ((d: DepData | null) => void) | null = null;
parentPort?.on('message', (m: any) => {
  if (m?.type === 'depsResult' && waiting) {
    const w = waiting;
    waiting = null;
    w(m.data ?? null);
  }
});

const lookups = (inv: DepInventory, budgetMs: number) =>
  new Promise<DepData | null>(resolve => {
    waiting = resolve;
    parentPort?.postMessage({ type: 'deps', inv, budgetMs });
  });

runShip(workerData as ShipRunInput, lookups).then(
  r => {
    parentPort?.postMessage({ ok: true, r });
    parentPort?.close();
  },
  e => {
    parentPort?.postMessage({ ok: false, error: String(e?.message ?? e).slice(0, 300) });
    parentPort?.close();
  },
);
