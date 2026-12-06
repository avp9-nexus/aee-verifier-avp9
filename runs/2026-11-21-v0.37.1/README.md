# Run record: aee-verifier-avp9 against agent-evidence-vectors v0.37.1 (21 Nov 2026)

This folder is the record of one run of this repository's verifier against the `vectors/` corpus of
[probityai/agent-evidence-vectors](https://github.com/probityai/agent-evidence-vectors) at tag v0.37.1. Nothing in it
changes the verifier: the two builds below ran exactly as committed.

## What ran

| | |
|---|---|
| Corpus | `vectors/` of probityai/agent-evidence-vectors at `292b3e753d509c5485a405bece272dfe37e99d28` (tag v0.37.1); suiteRevision 32; corpusDigest `bf3e5befd71640757ff1b3f0af63507364b823b5e3f9059678f72f64a46e11c1`; manifestSha256 `5f828f57e4e6845a48d802ae6c9a32d3365b092aa7d23969a2daa7438ac7f368` |
| Harness | `packaging/run_vectors.py` from that commit, run with Python 3.14.4; the verifier ran on node v22.22.1 (`outputs/tool_versions.txt`) |
| Build of the study | commit `2849417ffde9654742d6d22a99b32351b9499dd0`, `aee-verify.mjs` sha256 `3950c6f494fa97674e8596d1b4b5c3725b1437a5859a422a1386ce03a9a2dd97` |
| Repaired head | commit `3304a6f9f4947b813b65faaf5f69a63e5231e3a1`, `aee-verify.mjs` sha256 `3e61d81d4de5d3dc5639a26a6e0665d43dc5e1a0ffb34c8216410a687f51384c` |

The two builds were run separately, and their figures are never added together.

## How it ran

- **Offline.** The harness runs and the corpus checks ran in a bubblewrap sandbox with no network. Inside it, `/projet` is the sandbox root and `aev/` is the extracted corpus. The adapter's own tests also ran on Windows (the files named `*_windows.txt`).
- **The corpus, checked file by file.** It came in as the codeload archive of `292b3e75` (13,702,819 bytes, sha256 `f192d5807bd33f4d97fa64f88f4244befaf1b2320a7664f269566beac1b7b9a6`). Before the runs and again after them, each extracted file was compared with the git tree the GitHub API returns for that commit (`git/trees/292b3e753d509c5485a405bece272dfe37e99d28?recursive=1`, not truncated): 15,570 of 15,570 blobs, same hashes, nothing missing, nothing extra. The check kept here is the one after the runs (`outputs/corpus_integrity.txt`, probe `probes/doc_theme_integrite.py`). The probe catches a missing, a changed and an extra file (`outputs/corpus_integrity_positive_control.txt`).
- **One side effect.** Before the runs, the harness's `--help` wrote 50 `__pycache__` files into the extracted tree: Python's compiled copies of the harness's own modules. The runs used `python3 -B` and wrote none. After the runs, the probe named those 50 files (`outputs/corpus_integrity_with_pycache.txt`), and they were removed before the check above.
- **The commands, as run.** The study build, as committed:

  ```
  python3 -B aev/packaging/run_vectors.py --vectors /projet/aev/vectors --verifier "node /projet/nexus_verif/2849417/aee-verify.mjs" --report /projet/nexus_runs/2849417/conformance-report.json
  ```

  The same build behind the adapter described below:

  ```
  python3 -B aev/packaging/run_vectors.py --vectors /projet/aev/vectors --verifier "node /projet/nexus_verif/adapt_verdict.mjs /projet/nexus_verif/2849417/aee-verify.mjs" --report /projet/nexus_runs/adapt_2849417/conformance-report.json
  ```

  The repaired head ran with the same two commands, with `3304a6f` in place of `2849417`. The four reports are in `reports/as-committed/<commit>/` and `reports/behind-adapter/<commit>/`.

## Results

| Build | Run | conform | pass | reasonParityMismatch | suiteRefusals | accepts | rejects | indeterminate |
|---|---|---|---|---|---|---|---|---|
| 2849417 | as committed | 0/288 | 0/288 | 0 | 1 | | | |
| 2849417 | behind the adapter | 283/288 | 63/288 | 220 | 1 | 63/63 | 220/223 | 0/2 |
| 3304a6f | as committed | 0/288 | 0/288 | 0 | 1 | | | |
| 3304a6f | behind the adapter | 286/288 | 63/288 | 223 | 1 | 63/63 | 223/223 | 0/2 |

In every report, `rail` reads `external` and `vectorsExecuted` is 288 of 288.

## Why an adapter

The verifier prints `"verdict":"accept"` or `"reject"` and exits 0 (valid) or 1 (invalid). The harness's verifier contract reads `verdict` as a validity string, `"valid"` or `"invalid"`, that must agree with the exit status, so every row of the runs as committed fails on that word (`verdict-not-established`). `adapter/adapt_verdict.mjs` runs a build unchanged and renames that one value (`accept` to `valid`, `reject` to `invalid`) in its last output line; its header lists what it guarantees and what it does not do. Evidence:

- its test, `adapter/test_adapt_verdict.mjs`: 59 of 59 cases, on Windows and on Linux (`outputs/adapter_bench_windows.txt`, `outputs/adapter_bench_linux.txt`);
- mutation: 35 of 35 mutants killed (`probes/sonde_mutants_adapt.mjs`, `outputs/adapter_mutants_windows.txt`); one mutant (looking `node` up on the PATH) first survived, and the test was strengthened before this record;
- forcing measured by our own tool, `juge_forcage`: 2 of 2 rules it can cut, a lower bound (`outputs/adapter_forcing_windows.txt`);
- on this corpus: for each of the 292 JSON files under `vectors/`, without a key policy and with one generated for the check, each build's output alone and behind the adapter are equal except for that one word: 584 of 584 runs for each build (`probes/sonde_differentiel_adapt.mjs`, `outputs/differential_2849417.txt`, `outputs/differential_3304a6f.txt`);
- the same check catches two deliberately false wrappers, one that renames nothing and one that also alters `result`: 584 of 584 runs flagged for each (`probes/controle_*.mjs`, `outputs/differential_false_wrapper_*.txt`).

## Disagreements

- **The study build accepts three reject vectors.** `v3c3a76f63bf8dda8` (expected `member-spelling`), `v590d80afd6a67f0f` and `vb370622a59690b75` (expected `fail-closed-substrate-row`). The intermediate commit `fab419b` rejects all three (`OLD_SPELLING_CARRIED`, `ROW_NO_EXPECTATION_NOT_PAIRED`), and the head keeps those answers.
- **Both builds, the indeterminate pair.** On `v78efec12284a51d6` and `v7cd4ebe08eb1605a` (family `signature-count-vs-payload-decode`), both builds answer invalid, as expected. They do so with one condition, `RECORD_ENVELOPE_MALFORMED`: the first stage checks the DSSE envelope as a whole, with no order between the signature count and the payload decode. That condition is none of the family's three declared readings.

`outputs/builds_on_disagreements.txt` holds each build's own answer on these five files, `fab419b` included.

## Labels

- The study build is part blind, part directed. It was written in October from the specification text (v0.12.1) and the "What the suite compares" section of the PyPI README. The repository README lists what we had seen of the corpus before and after. The adapter was written for this run, after reading the harness's verifier contract.
- The head is directed: it was repaired after the study's author wrote to us about readings 6, 12 and 25.
- Both builds are independent: nobody from the corpus's side wrote their code.

## A note on language

The probes and their outputs are in French, our working language. The words that carry a result:

- `IDENTIQUE`: identical;
- `IDENTIQUE HORS LE MOT`: identical except for the word;
- `ÉCART`: mismatch;
- `TUÉ`: killed;
- `SURVIT`: survives;
- `témoin`: control;
- `écarts par motif`: mismatches by reason.

## Files

The four reports and the sandbox outputs are the files written in the sandbox, compared by sha256 with the originals there before they were placed here. The adapter and the probes are the files that ran, compared by sha256 with the copies injected into the sandbox; the mutation probe ran on Windows only. The three `*_windows.txt` outputs were written here directly. The commit that published this folder pins every file in it.

Built and run with Claude Code (Claude Opus 5.5), reviewed by avp9.
