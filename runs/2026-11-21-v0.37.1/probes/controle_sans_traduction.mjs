// TÉMOIN FAUX n° 1 pour sonde_differentiel_adapt.mjs — un « enveloppeur » qui ne traduit RIEN : il lance le build et
// rend sa sortie, son stderr et son code tels quels. La sonde doit ROUGIR sur chaque run qui porte un verdict
// (« verdict "accept" → "accept" », « "reject" → "reject" »), et seulement sur ceux-là.
import { spawnSync } from 'node:child_process';
const [build, ...rest] = process.argv.slice(2);
const r = spawnSync(process.execPath, [build, ...rest], { stdio: ['inherit', 'pipe', 'inherit'], env: process.env });
process.stdout.write(r.stdout);
process.exitCode = r.status;
