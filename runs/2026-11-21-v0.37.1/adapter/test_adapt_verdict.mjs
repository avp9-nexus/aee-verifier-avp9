#!/usr/bin/env node
// test_adapt_verdict.mjs — the bench of adapt_verdict.mjs: each guarantee G1-G5 of its header has its
// cases here. One line per case, then the count; exit 0 only if every case holds.
// USAGE : node test_adapt_verdict.mjs   (beside adapt_verdict.mjs)
//
// Three layers: the pure functions (lastLine, renameVerdict, decide), so that the failure branches
// (a signal, a spawn error, a stdout that is not UTF-8) are proved on any platform; then the wrapper
// run as the harness runs it, against two fake builds written to a temporary directory: `replay.mjs`
// writes the stdout, stderr and exit status it is given, `probe.mjs` answers with what it received
// (node binary, AEE_SUBSTRATE_KEYS, stdin, arguments).

import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { lastLine, renameVerdict, decide, RENAME } from './adapt_verdict.mjs';

const ADAPT = join(dirname(fileURLToPath(import.meta.url)), 'adapt_verdict.mjs');
let ok = 0;
let ko = 0;
function cas(id, nom, vrai, detail) {
  if (vrai) { ok++; console.log(`✓ ${id} ${nom}`); return; }
  ko++;
  console.log(`✗ ${id} ${nom}${detail === undefined ? '' : ` — ${detail}`}`);
}
const egal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const BS = String.fromCharCode(92); // a backslash, written without an escape sequence

// ── importing the wrapper runs nothing (its CLI runs only as the main module) ───────────────────
cas('I1', 'importing the wrapper leaves the exit status alone', process.exitCode === undefined, String(process.exitCode));

// ── lastLine (G3) ───────────────────────────────────────────────────────────────────────────────
cas('L1', 'an empty text has no last line', lastLine('') === null);
cas('L2', 'only blank lines: none', lastLine('\n \n\t\n') === null);
cas('L3', 'the last of two lines, its newline after it', egal(lastLine('a\nb\n'), { before: 'a\n', line: 'b', after: '\n' }), JSON.stringify(lastLine('a\nb\n')));
cas('L4', 'trailing blank lines stay after it', egal(lastLine('a\n  \n'), { before: '', line: 'a', after: '\n  \n' }), JSON.stringify(lastLine('a\n  \n')));
cas('L5', 'a CRLF stays in the terminator', egal(lastLine('x\r\n'), { before: '', line: 'x', after: '\r\n' }), JSON.stringify(lastLine('x\r\n')));
cas('L6', 'no final newline', egal(lastLine('p\nx'), { before: 'p\n', line: 'x', after: '' }), JSON.stringify(lastLine('p\nx')));
const textes = ['a\nb\n', 'a\n  \n', 'x\r\n', 'p\nx', '\n\nz\n\n\n', 'one', 'x\n\r\n'];
cas('L7', 'before + line + after rebuilds every text', textes.every((t) => { const l = lastLine(t); return l !== null && l.before + l.line + l.after === t; }));

// ── renameVerdict (G4, G5) ──────────────────────────────────────────────────────────────────────
const R = (s) => renameVerdict(s);
cas('R1', 'accept becomes valid, nothing else moves',
  egal(R('{"verdict":"accept","codes":[],"result":"pass","tiers":["attested"]}'), { line: '{"verdict":"valid","codes":[],"result":"pass","tiers":["attested"]}', note: null }));
cas('R2', 'reject becomes invalid, primaryCode kept',
  egal(R('{"verdict":"reject","codes":["A","B"],"result":null,"tiers":[],"primaryCode":"A"}'), { line: '{"verdict":"invalid","codes":["A","B"],"result":null,"tiers":[],"primaryCode":"A"}', note: null }));
cas('R3', 'member order is kept', R('{"codes":[],"verdict":"accept"}').line === '{"codes":[],"verdict":"valid"}');
cas('R4', 'a nested verdict is not touched', R('{"verdict":"reject","details":{"verdict":"accept"}}').line === '{"verdict":"invalid","details":{"verdict":"accept"}}');
for (const [id, v] of [['R5a', '1'], ['R5b', 'true'], ['R5c', 'null'], ['R5d', '{}'], ['R5e', '["accept"]']]) {
  const s = `{"verdict":${v},"codes":[]}`;
  cas(id, `a verdict that is not a string (${v}) passes untouched`, egal(R(s), { line: s, note: null }));
}
for (const [id, v] of [['R6a', 'valid'], ['R6b', 'invalid'], ['R6c', 'ACCEPT'], ['R6d', 'accept '], ['R6e', '']]) {
  const s = `{"verdict":"${v}"}`;
  cas(id, `another value ("${v}") passes untouched`, egal(R(s), { line: s, note: null }));
}
for (const [id, v] of [['R7a', 'constructor'], ['R7b', 'toString'], ['R7c', '__proto__'], ['R7d', 'hasOwnProperty']]) {
  const s = `{"verdict":"${v}"}`;
  cas(id, `a prototype name ("${v}") is not a word of the table`, egal(R(s), { line: s, note: null }));
}
cas('R8a', 'no verdict member: untouched', egal(R('{"codes":[],"result":"pass"}'), { line: '{"codes":[],"result":"pass"}', note: null }));
cas('R8b', 'a verdict under __proto__ is not an own member', egal(R('{"__proto__":{"verdict":"accept"}}'), { line: '{"__proto__":{"verdict":"accept"}}', note: null }));
for (const [id, s] of [['R9a', 'accept'], ['R9b', '{"verdict":"accept"'], ['R9c', '"accept"'], ['R9d', '["accept"]'], ['R9e', 'null'], ['R9f', '[{"verdict":"accept"}]']]) {
  cas(id, `not a JSON object (${s}) passes untouched`, egal(R(s), { line: s, note: null }));
}
const echappe = `{"verdict":"accept","codes":["${BS}u00e9"]}`;
for (const [id, s] of [['R10a', '{"verdict": "accept"}'], ['R10b', '{"verdict":"accept","codes":[1.0]}'], ['R10c', echappe], ['R10d', ' {"verdict":"accept"}']]) {
  const r = R(s);
  cas(id, `a line that does not serialise back (${s}) passes untouched, with a note`, r.line === s && typeof r.note === 'string' && r.note.includes('untouched'), JSON.stringify(r));
}
cas('R11', 'the table is exactly the two words, frozen', egal(RENAME, { accept: 'valid', reject: 'invalid' }) && Object.isFrozen(RENAME));

// ── decide (G2, G3) ─────────────────────────────────────────────────────────────────────────────
const B = (s) => Buffer.from(s, 'utf8');
const d1 = decide({ error: new Error('spawn ENOENT'), status: null, signal: null, stdout: B('{"verdict":"accept"}\n') });
cas('D1', 'a build that cannot be run: exit 2, nothing on stdout', d1.code === 2 && d1.out === null && d1.note.includes('could not be run'), JSON.stringify(d1));
const d2 = decide({ status: null, signal: 'SIGKILL', stdout: B('{"verdict":"accept"}\n') });
cas('D2', 'a build that died on a signal: exit 2, nothing on stdout', d2.code === 2 && d2.out === null && d2.note.includes('SIGKILL'), JSON.stringify(d2));
const d3 = decide({ status: null, signal: null, stdout: B('{"verdict":"accept"}\n') });
cas('D3', 'no exit status: exit 2, nothing on stdout', d3.code === 2 && d3.out === null && typeof d3.note === 'string', JSON.stringify(d3));
const pasUtf8 = Buffer.from([0x7b, 0xff, 0x7d, 0x0a]);
const d4 = decide({ status: 0, signal: null, stdout: pasUtf8 });
cas('D4', 'a stdout that is not UTF-8 passes byte for byte', d4.code === 0 && Buffer.isBuffer(d4.out) && d4.out.equals(pasUtf8) && d4.note === null);
const d5 = decide({ status: 2, signal: null, stdout: Buffer.alloc(0) });
cas('D5', 'empty stdout, status 2: empty out, exit 2', d5.code === 2 && Buffer.isBuffer(d5.out) && d5.out.length === 0 && d5.note === null);
const d6 = decide({ status: 1, signal: null, stdout: null });
cas('D6', 'no stdout at all, status 1: empty out, exit 1', d6.code === 1 && Buffer.isBuffer(d6.out) && d6.out.length === 0);
const d7 = decide({ status: 1, signal: null, stdout: B('{"verdict":"reject","codes":["X"]}\n') });
cas('D7', 'status 1 with reject: rewritten, exit 1', d7.code === 1 && d7.out.toString('utf8') === '{"verdict":"invalid","codes":["X"]}\n');
const d8 = decide({ status: 1, signal: null, stdout: B('{"verdict":"accept"}\n') });
cas('D8', 'a contradiction stays for the harness to see (exit 1, accept -> valid)', d8.code === 1 && d8.out.toString('utf8') === '{"verdict":"valid"}\n');
const d9 = decide({ status: 0, signal: null, stdout: B('{"verdict": "accept"}\n') });
cas('D9', 'the note of a line that does not serialise back is carried', d9.code === 0 && d9.out.toString('utf8') === '{"verdict": "accept"}\n' && typeof d9.note === 'string');

// ── the wrapper, run as the harness runs it (G1-G5) ─────────────────────────────────────────────
const bac = mkdtempSync(join(tmpdir(), 'adapt-verdict-'));
try {
  const REPLAY = join(bac, 'replay.mjs');
  writeFileSync(REPLAY, [
    "const e = process.env;",
    "if (e.FAKE_ERR_B64) process.stderr.write(Buffer.from(e.FAKE_ERR_B64, 'base64'));",
    "if (e.FAKE_OUT_B64) process.stdout.write(Buffer.from(e.FAKE_OUT_B64, 'base64'));",
    "process.exitCode = Number(e.FAKE_CODE ?? 0);",
    '',
  ].join('\n'));
  const PROBE = join(bac, 'probe.mjs');
  writeFileSync(PROBE, [
    "import { readFileSync } from 'node:fs';",
    "const stdin = readFileSync(0, 'utf8');",
    "const codes = [process.execPath, process.env.AEE_SUBSTRATE_KEYS ?? 'unset', String(stdin.length), ...process.argv.slice(2)];",
    "process.stdout.write(JSON.stringify({ verdict: 'accept', codes }) + '\\n');",
    '',
  ].join('\n'));
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  const sansCle = () => { const env = { ...process.env }; delete env.AEE_SUBSTRATE_KEYS; return env; };
  const rejoue = ({ out, err, code }) => spawnSync(process.execPath, [ADAPT, REPLAY, 'vector.json'], {
    encoding: 'utf8',
    input: '',
    env: { ...sansCle(), FAKE_OUT_B64: out === undefined ? '' : b64(out), FAKE_ERR_B64: err === undefined ? '' : b64(err), FAKE_CODE: String(code) },
  });
  const vu = (r) => JSON.stringify({ status: r.status, stdout: r.stdout, stderr: r.stderr });

  const c1 = rejoue({ out: '{"verdict":"accept","codes":[],"result":"pass","tiers":["attested"]}\n', code: 0 });
  cas('C1', 'accept, exit 0: valid, exit 0, stderr empty', c1.status === 0 && c1.stdout === '{"verdict":"valid","codes":[],"result":"pass","tiers":["attested"]}\n' && c1.stderr === '', vu(c1));
  const c2 = rejoue({ out: '{"verdict":"reject","codes":["X"],"result":null,"tiers":[],"primaryCode":"X"}\n', code: 1 });
  cas('C2', 'reject, exit 1: invalid, exit 1', c2.status === 1 && c2.stdout === '{"verdict":"invalid","codes":["X"],"result":null,"tiers":[],"primaryCode":"X"}\n', vu(c2));
  const c3 = rejoue({ err: 'cannot judge\n', code: 2 });
  cas('C3', 'not judged (exit 2, stderr only): passes as is', c3.status === 2 && c3.stdout === '' && c3.stderr === 'cannot judge\n', vu(c3));
  const c4 = rejoue({ out: '{"verdict":"accept","codes":["early"]}\n{"verdict":"reject","codes":[]}\n\n', code: 1 });
  cas('C4', 'only the last non-empty line is rewritten', c4.status === 1 && c4.stdout === '{"verdict":"accept","codes":["early"]}\n{"verdict":"invalid","codes":[]}\n\n', vu(c4));
  const c5 = rejoue({ out: '{"verdict":"accept"}\n', code: 3 });
  cas('C5', 'the exit status is the build\'s own (3)', c5.status === 3 && c5.stdout === '{"verdict":"valid"}\n', vu(c5));
  const c6 = rejoue({ out: '{"verdict":"accept"}\n', err: 'a\nb', code: 0 });
  cas('C6', 'stderr passes byte for byte', c6.status === 0 && c6.stderr === 'a\nb', vu(c6));
  const c7 = rejoue({ out: '{"verdict": "accept"}\n', code: 0 });
  cas('C7', 'a line that does not serialise back passes untouched, noted on stderr', c7.status === 0 && c7.stdout === '{"verdict": "accept"}\n' && c7.stderr.includes('untouched'), vu(c7));

  // C8 runs the wrapper with a PATH that holds no node at all (only the fake builds' directory): the build must
  // still start, from the very binary that runs the wrapper, not from whatever `node` a PATH would find.
  const sansNodeAuPath = () => {
    const env = sansCle();
    for (const k of Object.keys(env)) if (k.toLowerCase() === 'path') delete env[k];
    return { ...env, PATH: bac };
  };
  const c8 = spawnSync(process.execPath, [ADAPT, PROBE, 'dir with space/v 1.json', '--x'], { encoding: 'utf8', input: 'xyz', env: { ...sansNodeAuPath(), AEE_SUBSTRATE_KEYS: '/k/keys.json' } });
  let c8o = null;
  try { c8o = JSON.parse(c8.stdout); } catch { c8o = null; }
  cas('C8', 'the build gets the same node binary (no node on PATH), the key policy, stdin and its arguments',
    c8.status === 0 && c8o !== null && c8o.verdict === 'valid' && egal(c8o.codes, [process.execPath, '/k/keys.json', '3', 'dir with space/v 1.json', '--x']), vu(c8));
  const c9 = spawnSync(process.execPath, [ADAPT, PROBE, 'v.json'], { encoding: 'utf8', input: '', env: sansCle() });
  let c9o = null;
  try { c9o = JSON.parse(c9.stdout); } catch { c9o = null; }
  cas('C9', 'without a key policy the build sees none', c9.status === 0 && c9o !== null && c9o.codes[1] === 'unset' && c9o.codes[2] === '0', vu(c9));

  const c10 = spawnSync(process.execPath, [ADAPT, join(bac, 'absent.mjs'), 'v.json'], { encoding: 'utf8', input: '' });
  cas('C10', 'a build file that does not exist: exit 2, nothing on stdout', c10.status === 2 && c10.stdout === '' && c10.stderr.includes('no build at'), vu(c10));
  const c11 = spawnSync(process.execPath, [ADAPT], { encoding: 'utf8', input: '' });
  cas('C11', 'no argument: exit 2, nothing on stdout, the usage on stderr', c11.status === 2 && c11.stdout === '' && c11.stderr.includes('usage'), vu(c11));
} finally {
  rmSync(bac, { recursive: true, force: true });
}

console.log(`${ok}/${ok + ko} ${ko ? 'ROUGE' : 'VERT'}`);
process.exitCode = ko ? 1 : 0;
