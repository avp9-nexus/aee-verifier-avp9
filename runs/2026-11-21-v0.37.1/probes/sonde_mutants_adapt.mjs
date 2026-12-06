// Sonde de mutation de adapt_verdict.mjs — juge_forcage ne sait couper ici que 2 sites (les motifs) : les règles
// portées par le flot de contrôle (la table, la garde null, le typeof, le hasOwn, l'aller-retour, les branches
// erreur/signal/statut/UTF-8, l'existence du build, l'environnement, stdin, stderr, les arguments, le binaire, le
// code de sortie, isMain, maxBuffer) lui sont invisibles. Chaque mutant fausse UNE règle (remplacement EXACT, présent
// une seule fois, sinon REFUS) dans une COPIE jetable, et lance le banc copié à côté : le mutant doit être TUÉ
// (exit ≠ 0). Témoin : l'enveloppeur non muté doit passer (exit 0).
// Usage : node outils/sonde.mjs sonde_mutants_adapt.mjs <dossier de adapt_verdict.mjs et de son banc>
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const [, , dSource] = process.argv;
if (!dSource) { console.log('usage : node outils/sonde.mjs sonde_mutants_adapt.mjs <dossier>'); process.exit(2); }
const src = readFileSync(join(dSource, 'adapt_verdict.mjs'), 'utf8');
const MUTANTS = [
  ['M1 accept ne se renomme plus', "accept: 'valid'", "accept: 'accept'"],
  ['M2 reject ne se renomme plus', "reject: 'invalid'", "reject: 'reject'"],
  ['M3 les deux mots croisés', "{ accept: 'valid', reject: 'invalid' }", "{ accept: 'invalid', reject: 'valid' }"],
  ['M4 la table non gelée', "Object.freeze({ accept: 'valid', reject: 'invalid' })", "({ accept: 'valid', reject: 'invalid' })"],
  ['M5 la PREMIÈRE ligne au lieu de la dernière', 'for (let i = lines.length - 1; i >= 0; i--) {', 'for (let i = 0; i < lines.length; i++) {'],
  ['M6 les lignes vides ne sont plus sautées', "if (body.trim() !== '') {", 'if (true) {'],
  ['M7 le CR reste dans la ligne', ".replace(/\\r?\\n$/, '')", ".replace(/\\n$/, '')"],
  ['M8 sans la garde null', 'o === null || typeof o.verdict', 'typeof o.verdict'],
  ['M9 sans le typeof string', "typeof o.verdict !== 'string' || ", ''],
  ['M10 hasOwn remplacé par in', '!Object.hasOwn(RENAME, o.verdict)', '!(o.verdict in RENAME)'],
  ['M11 sans le contrôle d\'aller-retour', 'if (JSON.stringify(o) !== line) return', 'if (false) return'],
  ['M12 sans la branche erreur', 'if (r.error) return', 'if (false) return'],
  ['M13 sans la branche signal', 'if (r.signal) return', 'if (false) return'],
  ['M14 sans le contrôle du statut', 'if (!Number.isInteger(r.status)) return', 'if (false) return'],
  ['M15 sans le contrôle UTF-8', "if (!Buffer.from(text, 'utf8').equals(raw)) return", 'if (false) return'],
  ['M16 la sortie d\'un build non lancé transmise', 'out: null, note: `the build could not be run', 'out: r.stdout, note: `the build could not be run'],
  ['M17 la sortie d\'un build tué transmise', 'out: null, note: `the build died on', 'out: r.stdout, note: `the build died on'],
  ['M18 le statut réécrit à 0', 'note, code: r.status };', 'note, code: 0 };'],
  ['M19 sans le contrôle d\'existence du build', 'if (!existsSync(build)) {', 'if (false) {'],
  ['M20 sans le contrôle d\'argument', 'if (!build) {', 'if (false) {'],
  ['M21 l\'environnement vidé', 'env: process.env,', 'env: {},'],
  ['M22 stdin coupé', "stdio: ['inherit', 'pipe', 'inherit']", "stdio: ['ignore', 'pipe', 'inherit']"],
  ['M23 stderr coupé', "stdio: ['inherit', 'pipe', 'inherit']", "stdio: ['inherit', 'pipe', 'ignore']"],
  ['M24 les arguments du build perdus', 'spawnSync(process.execPath, [build, ...rest], {', 'spawnSync(process.execPath, [build], {'],
  ['M25 node cherché dans le PATH', 'spawnSync(process.execPath, [build, ...rest], {', "spawnSync('node', [build, ...rest], {"],
  ['M26 la note jamais écrite', 'if (d.note) process.stderr.write', 'if (false) process.stderr.write'],
  ['M27 le code de sortie forcé à 0', 'return d.code;', 'return 0;'],
  ['M28 isMain toujours vrai', 'if (isMain) process.exitCode', 'if (true) process.exitCode'],
  ['M29 isMain toujours faux', 'if (isMain) process.exitCode', 'if (false) process.exitCode'],
  ['M30 maxBuffer minuscule', 'maxBuffer: 256 * 1024 * 1024,', 'maxBuffer: 16,'],
  ['M31 stdout jamais écrit', 'if (d.out) process.stdout.write(d.out);', 'if (false) process.stdout.write(d.out);'],
  ['M32 le terminateur de la ligne perdu', "after: lines[i].slice(body.length) + lines.slice(i + 1).join('')", "after: lines.slice(i + 1).join('')"],
  ['M33 ce qui précède la ligne perdu', "before: lines.slice(0, i).join('')", "before: ''"],
  ['M34 sans repli pour un stdout absent', 'const raw = r.stdout ?? Buffer.alloc(0);', 'const raw = r.stdout;'],
  ['M35 la réécriture renvoie l\'ancienne ligne', 'return { line: JSON.stringify(o), note: null };', 'return { line, note: null };'],
];

const travail = mkdtempSync(join(tmpdir(), 'mutants-adapt-'));
function lancer(nom, texte) {
  const d = join(travail, nom.split(' ')[0]);
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, 'adapt_verdict.mjs'), texte);
  copyFileSync(join(dSource, 'test_adapt_verdict.mjs'), join(d, 'test_adapt_verdict.mjs'));
  const r = spawnSync(process.execPath, [join(d, 'test_adapt_verdict.mjs')], { encoding: 'utf8', timeout: 300000 });
  const lignes = String(r.stdout || '').trim().split('\n');
  const premier = lignes.find((l) => l.startsWith('✗')) || (String(r.stderr || '').trim().split('\n')[0] || '');
  return { code: r.status, bilan: lignes[lignes.length - 1], echecs: lignes.filter((l) => l.startsWith('✗')).length, premier };
}

let ko = 0;
try {
  const t = lancer('T0 témoin', src);
  console.log(`T0 témoin (non muté) : exit ${t.code} — ${t.bilan}`);
  if (t.code !== 0) ko++;
  for (const [nom, de, vers] of MUTANTS) {
    const n = src.split(de).length - 1;
    if (n !== 1) { console.log(`⛔ ${nom} : le motif apparaît ${n} fois (1 attendue) — mutant NON appliqué`); ko++; continue; }
    const r = lancer(nom, src.replace(de, vers));
    const tue = r.code !== 0;
    if (!tue) ko++;
    console.log(`${tue ? '✓ TUÉ' : '⛔ SURVIT'} ${nom} : exit ${r.code}, ${r.echecs} cas en échec — ${r.bilan}${tue ? ` — 1er : ${r.premier.slice(0, 110)}` : ''}`);
  }
} finally {
  rmSync(travail, { recursive: true, force: true });
}
console.log(ko ? `⛔ ${ko} défaut(s) sur témoin + ${MUTANTS.length} mutants` : `✓ témoin vert, ${MUTANTS.length} mutants sur ${MUTANTS.length} tués`);
process.exit(ko ? 1 : 0);
