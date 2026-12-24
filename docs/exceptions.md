# Exceptions

Rules from [`standards/core.md`](https://github.com/deathpie/.github/blob/main/standards/core.md)
and [`standards/owner.md`](https://github.com/deathpie/.github/blob/main/standards/owner.md) that
this repository cannot meet, with the reason and the date to revisit.

| Rule       | Reason                                                                                                                                                                                                           | Revisit    |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| C1.6       | The repository is a profile README; its only code is the hook scripts. The owner standard keeps it license-free until it grows code of its own.                                                                  | 2027-02-23 |
| C2.2, C5.1 | The owner standard gives this repository no CI, so there is no required check and no median to report. The pull request itself is the gate.                                                                      | 2027-02-23 |
| C7.5       | `lint`, `typecheck` and `test` have nothing to run: the only code is the hook scripts, and there is no dependency manifest or workflow. `install`, `hooks`, `fmt`, `fmt-check`, `agent-files` and `check` exist. | 2027-02-23 |
