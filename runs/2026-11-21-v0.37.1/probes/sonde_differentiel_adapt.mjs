// Épreuve sur le CAS RÉEL de adapt_verdict.mjs : sur chaque fichier .json d'un dossier de vecteurs, dans les deux
// modes du harnais (sans AEE_SUBSTRATE_KEYS, puis avec une politique de clé Ed25519 réelle générée ici), le build
// seul et le build sous l'enveloppeur tournent dans le MÊME environnement. Exigé, par la confrontation des sorties
// et sans réutiliser la logique de l'enveloppeur : même code de sortie ; même stderr ; mêmes octets de stdout hors
// de la dernière ligne non vide ; cette ligne, parsée des deux côtés, égale membre à membre une fois `verdict`
// retiré ; et `verdict` traduit exactement (accept → valid, reject → invalid), ou identique s'il n'est pas l'un des
// deux mots. Rien du contenu d'un vecteur n'est affiché : des comptes, et le NOM des fichiers en écart.
// Usage (dans le bac) : node sonde_differentiel_adapt.mjs <dossier des vecteurs> <aee-verify.mjs> <adapt_verdict.mjs>
import { readdirSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join, relative } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';

const [, , dVecteurs, build, adapt] = process.argv;
if (!dVecteurs || !build || !adapt) { console.log('usage : node sonde_differentiel_adapt.mjs <vecteurs> <build> <adaptateur>'); process.exit(2); }

const fichiers = [];
(function parcourir(d) {
  for (const e of readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    const p = join(d, e.name);
    if (e.isDirectory()) parcourir(p);
    else if (e.isFile() && e.name.endsWith('.json')) fichiers.push(p);
  }
})(dVecteurs);

const tmp = mkdtempSync(join(tmpdir(), 'differentiel-'));
const cle = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const politique = join(tmp, 'keys.json');
writeFileSync(politique, JSON.stringify({ substrateObservationKeys: [{ keyid: 'differential-probe', publicKeyHex: cle }] }));

const MOT = { accept: 'valid', reject: 'invalid' };
function derniere(t) {
  const lignes = t.split('\n');
  for (let i = lignes.length - 1; i >= 0; i--) if (lignes[i].replace(/\r$/, '').trim() !== '') return { i, lignes };
  return null;
}
function confronter(a, b) {
  if (a.status !== b.status) return `code ${a.status} ≠ ${b.status}`;
  if (a.stderr !== b.stderr) return 'stderr différent';
  const da = derniere(a.stdout);
  const db = derniere(b.stdout);
  if (!da || !db) return da || db ? 'une seule des deux sorties a une dernière ligne' : (a.stdout === b.stdout ? null : 'stdout vide d\'un côté seulement');
  if (da.i !== db.i || da.lignes.length !== db.lignes.length) return 'nombre de lignes différent';
  for (let k = 0; k < da.lignes.length; k++) if (k !== da.i && da.lignes[k] !== db.lignes[k]) return `ligne ${k + 1} différente hors de la dernière`;
  let oa;
  let ob;
  try { oa = JSON.parse(da.lignes[da.i]); ob = JSON.parse(db.lignes[db.i]); } catch { return da.lignes[da.i] === db.lignes[db.i] ? null : 'dernière ligne non JSON et différente'; }
  const attendu = typeof oa?.verdict === 'string' && Object.hasOwn(MOT, oa.verdict) ? MOT[oa.verdict] : oa?.verdict;
  if (ob?.verdict !== attendu) return `verdict ${JSON.stringify(oa?.verdict)} → ${JSON.stringify(ob?.verdict)}`;
  const sans = (o) => { const c = { ...o }; delete c.verdict; return JSON.stringify(c); };
  if (sans(oa) !== sans(ob)) return 'un autre membre que verdict a changé';
  return null;
}

const comptes = { runs: 0, egaux: 0, traduits: 0, ecarts: 0, parMot: {} };
const ecarts = [];
try {
  for (const f of fichiers) {
    for (const mode of ['sans-cle', 'cle']) {
      const env = { ...process.env };
      delete env.AEE_SUBSTRATE_KEYS;
      if (mode === 'cle') env.AEE_SUBSTRATE_KEYS = politique;
      const o = { encoding: 'utf8', env, timeout: 60000 };
      const a = spawnSync(process.execPath, [build, f], o);
      const b = spawnSync(process.execPath, [adapt, build, f], o);
      comptes.runs++;
      const e = confronter(a, b);
      if (e) { comptes.ecarts++; ecarts.push(`${relative(dVecteurs, f)} (${mode}) : ${e}`); continue; }
      comptes.egaux++;
      if (a.stdout !== b.stdout) comptes.traduits++;
      const d = derniere(a.stdout);
      let mot = '(aucune ligne)';
      if (d) { try { mot = String(JSON.parse(d.lignes[d.i])?.verdict); } catch { mot = '(non JSON)'; } }
      comptes.parMot[`${mot} exit ${a.status}`] = (comptes.parMot[`${mot} exit ${a.status}`] || 0) + 1;
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`fichiers .json : ${fichiers.length} · runs confrontés (×2 modes) : ${comptes.runs}`);
console.log(`égaux hors traduction du verdict : ${comptes.egaux} (dont sortie traduite : ${comptes.traduits}) · écarts : ${comptes.ecarts}`);
console.log(`verdicts du build seul, par code de sortie : ${JSON.stringify(comptes.parMot)}`);
const parMotif = {};
for (const x of ecarts) { const m = x.slice(x.indexOf(' : ') + 3); parMotif[m] = (parMotif[m] || 0) + 1; }
if (ecarts.length) console.log(`écarts par motif : ${JSON.stringify(parMotif)}`);
for (const x of ecarts.slice(0, 5)) console.log(`  ÉCART ${x}`);
if (ecarts.length > 5) console.log(`  … et ${ecarts.length - 5} autre(s), comptés ci-dessus`);
console.log(`VERDICT : ${comptes.ecarts === 0 && comptes.runs > 0 ? 'IDENTIQUE HORS LE MOT' : 'ÉCART'}`);
process.exit(comptes.ecarts === 0 && comptes.runs > 0 ? 0 : 1);
