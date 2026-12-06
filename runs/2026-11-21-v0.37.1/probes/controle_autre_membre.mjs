// TÉMOIN FAUX n° 2 pour sonde_differentiel_adapt.mjs — un « enveloppeur » qui traduit le verdict CORRECTEMENT mais
// altère aussi `result` sur la ligne réécrite. La sonde doit ROUGIR (« un autre membre que verdict a changé ») sur
// chaque run qui porte un verdict, et seulement sur ceux-là.
import { spawnSync } from 'node:child_process';
const MOT = { accept: 'valid', reject: 'invalid' };
const [build, ...rest] = process.argv.slice(2);
const r = spawnSync(process.execPath, [build, ...rest], { stdio: ['inherit', 'pipe', 'inherit'], env: process.env });
const lignes = r.stdout.toString('utf8').split('\n');
for (let i = lignes.length - 1; i >= 0; i--) {
  if (lignes[i].trim() === '') continue;
  try {
    const o = JSON.parse(lignes[i]);
    if (o && typeof o.verdict === 'string' && Object.hasOwn(MOT, o.verdict)) { o.verdict = MOT[o.verdict]; o.result = 'altered'; lignes[i] = JSON.stringify(o); }
  } catch { /* ligne non JSON : laissée */ }
  break;
}
process.stdout.write(lignes.join('\n'));
process.exitCode = r.status;
