# Run record: aee-verifier-avp9 against agent-evidence-vectors v0.40.0 (6 Dec 2026)

This folder is the record of one run of this repository's verifier against the `vectors/` corpus of
[probityai/agent-evidence-vectors](https://github.com/probityai/agent-evidence-vectors) at tag v0.40.0. Nothing in it
changes the verifier: the two builds below ran exactly as committed. An earlier run against v0.37.1, with the same
builds, the same adapter and the same commands, is recorded in `../2026-11-21-v0.37.1/`.

## What ran

| | |
|---|---|
| Corpus | `vectors/` of probityai/agent-evidence-vectors at `67bf0158810bd224f50f9d6ee4689d8ea3ce2e6f` (tag v0.40.0); suiteRevision 32; corpusDigest `bf3e5befd71640757ff1b3f0af63507364b823b5e3f9059678f72f64a46e11c1`; manifestSha256 `5f828f57e4e6845a48d802ae6c9a32d3365b092aa7d23969a2daa7438ac7f368` |
| Harness | `packaging/run_vectors.py` from that commit, run with Python 3.14.4; the verifier ran on node v22.22.1 (`outputs/tool_versions.txt`) |
| Build of the study | commit `2849417ffde9654742d6d22a99b32351b9499dd0`, `aee-verify.mjs` sha256 `3950c6f494fa97674e8596d1b4b5c3725b1437a5859a422a1386ce03a9a2dd97` |
| Repaired head | commit `3304a6f9f4947b813b65faaf5f69a63e5231e3a1`, `aee-verify.mjs` sha256 `3e61d81d4de5d3dc5639a26a6e0665d43dc5e1a0ffb34c8216410a687f51384c` |

The two builds were run separately, and their figures are never added together.

## The corpus since v0.37.1

The suiteRevision, the corpusDigest and the manifestSha256 above are the values the v0.37.1 run reported. The git tree
of `vectors/` is not the same (`090c6cc20d6844033138139062c1ea0adb1d56c3` at v0.37.1, `72e0fe4accb6078cbe31f957b240f1e7946adee8`
here), and the folder now holds 293 JSON files where it held 292, so the adapter check below was run again on this tree
rather than carried over.

## How it ran

- **Offline.** The harness runs and the corpus checks ran in a bubblewrap sandbox with no network. Inside it, `/projet` is the sandbox root and `aev/` is the extracted corpus.
- **The corpus, checked file by file.** It came in as the codeload archive of `67bf0158` (17,558,562 bytes, sha256 `0fd5e552f78a6c412706c11e52d5dce22d995bf797e8ca14780ee75584214d3d`). Before the runs and again after them, each extracted file was compared with the git tree the GitHub API returns for that commit (`git/trees/67bf0158810bd224f50f9d6ee4689d8ea3ce2e6f?recursive=1`, not truncated, blobs and folders only): 19,066 of 19,066 blobs, same hashes, nothing missing, nothing extra. The check kept here is the one after the runs (`outputs/corpus_integrity.txt`). The probe catches a missing, a changed and an extra file (`outputs/corpus_integrity_positive_control.txt`).
- **No side effect this time.** The harness's `--help` ran with `python3 -B`, so unlike the v0.37.1 run it wrote no `__pycache__` files, and the check after the runs found the tree as it came in.
- **The commands, as run.** The study build, as committed and then behind the adapter:

  ```
  python3 -B aev/packaging/run_vectors.py --vectors /projet/aev/vectors --verifier "node /projet/nexus_verif/2849417/aee-verify.mjs" --report /projet/nexus_runs/2849417/conformance-report.json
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

In every report, `rail` reads `external` and `vectorsExecuted` is 288 of 288. Each row of this table equals the same row of the v0.37.1 run.

## Why an adapter

The verifier contract at this commit still reads `verdict`, when it is supplied, as a validity string that must agree with the exit status, and the verifier prints `"verdict":"accept"` or `"reject"`. So every row of the runs as committed fails on that word, and `adapt_verdict.mjs` renames that one value and nothing else. The adapter, its test and the probes are the files recorded in `../2026-11-21-v0.37.1/` (`adapter/`, `probes/`), injected into the sandbox with their sha256 compared on both sides. Evidence on this run:

- its test, run here on Linux: 59 of 59 cases (`outputs/adapter_bench_linux.txt`); the Windows test, mutation and forcing results in the v0.37.1 record are for the same file;
- on this corpus: for each of the 293 JSON files under `vectors/`, without a key policy and with one generated for the check, each build's output alone and behind the adapter are equal except for that one word: 586 of 586 runs for each build (`outputs/differential_2849417.txt`, `outputs/differential_3304a6f.txt`);
- the same check catches the two deliberately false wrappers, one that renames nothing and one that also alters `result`: 586 of 586 runs flagged for each (`outputs/differential_false_wrapper_*.txt`).

## Disagreements

The same five as in the v0.37.1 run, on the same files:

- **The study build accepts three reject vectors.** `v3c3a76f63bf8dda8` (expected `member-spelling`), `v590d80afd6a67f0f` and `vb370622a59690b75` (`fail-closed-substrate-row`). The intermediate commit `fab419b` rejects all three (`OLD_SPELLING_CARRIED`, `ROW_NO_EXPECTATION_NOT_PAIRED`), and the head keeps those answers.
- **Both builds, the indeterminate pair.** On `v78efec12284a51d6` and `v7cd4ebe08eb1605a` (family `signature-count-vs-payload-decode`), both builds answer invalid, as expected. They do so with one condition, `RECORD_ENVELOPE_MALFORMED`: the first stage checks the DSSE envelope as a whole, with no order between the signature count and the payload decode. That condition is none of the family's three declared readings.

`outputs/builds_on_disagreements.txt` holds each build's own answer on these five files, `fab419b` included.

## Labels

- The study build is part blind, part directed; the head is directed. The repository README lists what we had seen of the corpus before writing and repairing them.
- Both builds are independent: nobody from the corpus's side wrote their code.
- Running this corpus, here and on v0.37.1, is itself an exposure to it: the reports carry every vector's expectation. Both builds were written and repaired before the first of these runs.

## A note on language

The probes and their outputs are in French, our working language. The words that carry a result:

- `IDENTIQUE`: identical;
- `IDENTIQUE HORS LE MOT`: identical except for the word;
- `ÉCART`: mismatch;
- `écarts par motif`: mismatches by reason.

## Files

The four reports and the nine outputs are the files written in the sandbox, compared by sha256 with the originals there before they were placed here. The commit that published this folder pins every file in it.

Built and run with Claude Code (Claude Opus 5.5), reviewed by avp9.
