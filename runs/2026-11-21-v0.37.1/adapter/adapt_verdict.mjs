#!/usr/bin/env node
// adapt_verdict.mjs — run a frozen aee-verify build unchanged, and rename one value in its answer.
//
// USAGE : node adapt_verdict.mjs <path/to/aee-verify.mjs> <vector-file>
//   As the harness's verifier : --verifier "node adapt_verdict.mjs <path/to/aee-verify.mjs>"
//   (the harness appends <vector-file>, and sets AEE_SUBSTRATE_KEYS on its pinned pass).
//
// WHY. aee-verify (avp9-nexus/aee-verifier-avp9) prints one JSON line {"verdict":"accept"|"reject",...}
//   and exits 0 (valid) or 1 (invalid). The verifier contract of agent-evidence-vectors reads `verdict`
//   as a validity string ("valid"/"invalid") that must agree with the exit status, so "accept" agrees
//   with neither and every row fails on that word alone: 0 of 288 for both builds run against v0.37.1.
//   The builds stay frozen; this wrapper translates that one word and nothing else.
//
// WHAT IT GUARANTEES — each point has its cases in test_adapt_verdict.mjs:
//   G1 the build runs as itself: the same node binary, the build's path, the arguments after it, the
//      same environment (AEE_SUBSTRATE_KEYS included) and stdin; stderr is passed through untouched.
//   G2 the exit status is the build's own. A build file that does not exist, a build that cannot be
//      started, overflows the output buffer or dies on a signal makes this wrapper exit 2 with a line
//      on stderr and nothing on stdout: a failure of the run is never reported as a verdict.
//   G3 only the LAST non-empty stdout line is considered; every other stdout byte is passed as is, and
//      a stdout that is not valid UTF-8 is passed as is in full.
//   G4 that line is rewritten only if it is a JSON object whose `verdict` member is exactly the
//      string "accept" or "reject", and only if serialising it back unchanged gives the same bytes;
//      the rewrite then replaces that one value ("accept" -> "valid", "reject" -> "invalid").
//   G5 any other line (not JSON, not an object, no `verdict`, another value, or a line that does not
//      serialise back to itself) is passed through untouched; the last case is noted on stderr.
//
// WHAT IT DOES NOT DO: it reads no statement and judges nothing; it adds and drops no member and never
//   touches codes, result, tiers or primaryCode; it does not stop a build that hangs (the harness's
//   timeout applies to this process).

import { spawnSync } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const RENAME = Object.freeze({ accept: 'valid', reject: 'invalid' });

const USAGE = 'usage: node adapt_verdict.mjs <path/to/aee-verify.mjs> <vector-file>';

// G3 — the last non-empty line of a text, as { before, line, after } with before + line + after === text;
// null when every line is empty.
export function lastLine(text) {
  const lines = text.match(/[^\n]*\n|[^\n]+$/g) || [];
  for (let i = lines.length - 1; i >= 0; i--) {
    const body = lines[i].replace(/\r?\n$/, '');
    if (body.trim() !== '') {
      return { before: lines.slice(0, i).join(''), line: body, after: lines[i].slice(body.length) + lines.slice(i + 1).join('') };
    }
  }
  return null;
}

// G4/G5 — { line, note }: the line with its verdict renamed, or the line untouched (note says why when
// it looked like a verdict line).
export function renameVerdict(line) {
  let o;
  try { o = JSON.parse(line); } catch { return { line, note: null }; }
  // `null` is the one parsed value whose members cannot be read; any other value that is not an object (a number,
  // a string, an array) has no string `verdict` member, so the same test turns it away.
  if (o === null || typeof o.verdict !== 'string' || !Object.hasOwn(RENAME, o.verdict)) return { line, note: null };
  if (JSON.stringify(o) !== line) return { line, note: 'verdict line passed through untouched: it does not serialise back to the same bytes' };
  o.verdict = RENAME[o.verdict];
  return { line: JSON.stringify(o), note: null };
}

// G2/G3 — from a spawnSync result to { out, note, code }: what goes to stdout (null = nothing), the note
// for stderr (null = none), and the exit status.
export function decide(r) {
  if (r.error) return { out: null, note: `the build could not be run: ${r.error.message}`, code: 2 };
  if (r.signal) return { out: null, note: `the build died on ${r.signal}`, code: 2 };
  if (!Number.isInteger(r.status)) return { out: null, note: 'the build ended without an exit status', code: 2 };
  const raw = r.stdout ?? Buffer.alloc(0);
  const text = raw.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(raw)) return { out: raw, note: null, code: r.status };
  const last = lastLine(text);
  if (!last) return { out: raw, note: null, code: r.status };
  const { line, note } = renameVerdict(last.line);
  return { out: Buffer.from(last.before + line + last.after, 'utf8'), note, code: r.status };
}

function main(argv) {
  const [build, ...rest] = argv;
  if (!build) { process.stderr.write(`adapt_verdict: ${USAGE}\n`); return 2; }
  if (!existsSync(build)) { process.stderr.write(`adapt_verdict: no build at ${build}\n`); return 2; }
  const r = spawnSync(process.execPath, [build, ...rest], {
    stdio: ['inherit', 'pipe', 'inherit'],
    env: process.env,
    maxBuffer: 256 * 1024 * 1024,
  });
  const d = decide(r);
  if (d.note) process.stderr.write(`adapt_verdict: ${d.note}\n`);
  if (d.out) process.stdout.write(d.out);
  return d.code;
}

const isMain = (() => {
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
})();
if (isMain) process.exitCode = main(process.argv.slice(2));
