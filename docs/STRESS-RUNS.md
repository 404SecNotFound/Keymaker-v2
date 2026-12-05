# Stress run record

A dated record of `npm run test:stress` runs that passed, with the seed of each, so anyone can run the same seed again. The README section [Test it yourself](../README.md#test-it-yourself) explains what the command does.

Read this page for what it is. These runs were made by the project, on the project's own machines. They are not an independent audit. A pass covers only the inputs that run tried, and the README lists what a pass does not show. The most useful run is the one you make yourself.

## Runs on commit `acc63e8`

Both runs used the default ten minute budget and all five phases (the three fuzzers, the property tests and the container differential). Nothing failed in either run.

| Date | Seed | Time | Seeded rounds | Generated cases | Machine |
|---|---|---|---|---|---|
| 2026-12-03 | 1261502406 | 9m38s | 10 | 3,737,694 | macOS, Apple silicon, Node.js v26.7.0, Python 3.12.16 |
| 2026-12-03 | 3732176963 | 9m45s | 23 | 9,072,980 | macOS, Apple silicon, Node.js v26.7.0, Python 3.12.16 |

The last line each run printed, copied as it appeared.

```text
PASS  seed 1261502406, 9m38s, 5 phases, 10 rounds, 3,737,694 generated cases, commit acc63e8
PASS  seed 3732176963, 9m45s, 5 phases, 23 rounds, 9,072,980 generated cases, commit acc63e8
```

The second run finished more rounds in the same time. The reason was not measured. The count of rounds depends on the machine and the moment, not on the seed.

## Running the same seeds

```bash
git checkout acc63e8
npm ci
pip install -r reference/requirements.txt
npm run test:stress -- --seed 1261502406
npm run test:stress -- --seed 3732176963
```

Each round draws its inputs from the seed, the suite and the round number, so round 3 of a suite on your machine tests the same inputs as round 3 did here. How many rounds fit in ten minutes depends on your machine, so your case count will differ from the table.

## The fixed seed CI runs

The conformance workflow, which runs on every pull request, also has a short fixed-seed stress step.

```bash
npm run test:stress -- --seed 20261203 --quick --rounds 1
```

That step skips the first pass, because CI already runs those suites as separate steps, and runs the replay check plus exactly one seeded round of each suite. A green conformance run on a commit means this passed for that commit.

## Adding a run

Add a row and the final line the run printed, under a heading for the commit it ran on. Record only runs made on a clean checkout of a commit that is on `main`. If a run fails, do not record it here. Follow the reporting steps in the README instead.
