# Changelog

## 0.6.0 - 2026-12-01

### Added

- `pacspace-check open` reads a Shared Record link to a list of records. It asks for the link's code, reads the list and each record's seal history, and checks every record against the proof layer. The link's address names the list, so a list that was changed, a record left out of it and a record served that is not on it all fail. The report says how many records match, names each one that does not match or was not checked, lists when each entry was committed, and shows the fields the link reveals. It never says every record matches while one was not checked. A record written to since the link served it is reported, and is not a failure.
- `--full` with such a link reads each contract's whole log once and holds every record to it. It also shows a record that was set back to empty and written again before the first write the link serves, which the default read does not show. It reads from a mirror, not `--rpc`.
- `open --copy <path>` keeps a copy of such a link (`shared-record-copy/v1`) in a new file only its owner can read. `pacspace-check <copy.json>` checks it again: every record against the proof layer, and the list against the link's address when `--link-file <path>` gives the link again. Neither asks anything of the link's host. The copy holds the revealed fields in clear, and never the part of the link after `#`, the code or the link's handle.
- `open` names the address it reads a link from before it asks anything of it. A link on `records.pacspace.io` is read from `https://app.pacspace.io`. A link on any other address is read from that address, and is named as not a PacSpace address before a code is asked for and again beside the result. `--json` carries the same in a new `link` field.
- Exit codes for a list of records, or a copy of one: 0 every record matches; 1 the list or a record does not match; 3 the link or a record was not checked and none failed.

### Changed

- The code of a link to a list is sent once. A code the host refuses is not sent again, because five wrong codes stop the link's code for everyone. When the host is limiting how often the link can be opened, the checker says so, with the wait the host names.
- Reads of such a link's host are paced under its limits and wait out a `Retry-After`, three times at most and never longer than a minute. An answer larger than 16 MiB is not read, and no redirect is followed. A read that does not happen leaves its record "not checked", never "matches".
- A Shared Record link made before links carried a list of their records is reported as not checked, with exit code 3, and no code is asked for.

## 0.5.6 - 2026-11-18

### Security

- `--rpc` holds its endpoint to its own address: a redirect is not followed. An answer larger than 1 MiB is not read; a log range that large is asked again in smaller ranges. A 429 is retried three times at most, and never waited on longer than the timeout. Reading a contract's whole log now ends after sixty times the timeout in all (ten minutes by default), and pages must move forward. With any of these the report says the proof layer was not read, and why, with the exit code for a proof layer that could not be reached. An `--rpc` address given as `http://` that redirects to `https://` must now be given as `https://`.

### Changed

- `passed`, in `--json` and in the result `checkHistory()` returns, is true only when the report's `exitCode` is 0. Before, it could be true beside exit code 3 (the proof layer was not read) and beside exit code 1 (the file you hold was not matched, or a statement or its fingerprint does not match).

## 0.5.5 - 2026-11-17

### Security

- Reads from a mirror (the default source or `--source <url>`) hold the source to its own address: a redirect is not followed, and a next page is read only from the same source and the same contract's log. A page with more logs than were asked for is not read. A page larger than 1 MiB is asked for again in smaller pages, and a single answer larger than 1 MiB is not read. With a source that does any of these the report says the proof layer was not read, and why, and the exit code is the one for a proof layer that could not be reached. A source given as `http://` that redirects to `https://` is refused, and the report says why; give it as `https://`. With 0.5.4 such a source on the public mirrors already ended with exit code 3, without a reason. The list of where each entry was committed reads its pages under the same limits.

## 0.5.4 - 2026-11-16

### Added

- After a history file passes and matches the proof layer, the report lists where each entry was committed: the time, and a link to the write on an explorer of the proof layer. `--json` carries the same in a new `writes` field. This is information only: when it cannot be read the report says so, and the result and the exit code are what they were. `--no-lookup` leaves it out, `--offline` never makes it, and `release` and `open` do not make it.

## 0.5.3 - 2026-11-15

### Changed

- **Update the checker to check records started after this release. 0.5.2 and earlier report their history files as changed.**
- A record's history file no longer carries PacSpace's notes on the record layout.
- A file written under an earlier record layout is not checked by this version. The report says "This file was written under a record layout this version does not read, so it could not be checked." and the exit code is 2. Such a file is never reported as passing.
- `pacspace-check release` reads PacSpace's new release record.

## 0.5.2 - 2026-11-12

### Changed

- A file that cannot be read as JSON is no longer called "not a record history". The report says it could not be read, so it could not be checked. The exit code is still 2.
- After a changed file, the report no longer says the file carries no daily statement when it carries one. It says the daily statement was not compared.
- With --full, a daily statement that does not match the proof layer fails the check (exit code 1). Before, the report said so and the exit code stayed 0.

## 0.5.1 - 2026-11-11

### Changed

- The closing sentence is printed only when the check passes. Before, it was printed after a failed check too.

## 0.5.0 - 2026-10-16

### Changed

- **Update the checker before checking encrypted records started after format 2. 0.4.0 and earlier can't check them: they refuse such a record's seal history as not well formed.**
- Refuses the history of an encrypted record started before format 2: "This record uses an earlier encrypted format that this checker no longer accepts."
- The checker's words say "the proof layer" where they said "the public source" (TERMINOLOGY v2.28): its sentences ("Compared with the proof layer for this record: it matches."), the report's Proof layer line, the usage text, the package description and this package's README. Two sentences that said "the ledger" say "the proof layer" too. The `--json` report's fields and the exit codes do not change.
- The README says Node.js 20.19 or later, as `engines` does; it said 18.

### Added

- Reads record-disclosure/v2 and the histories of encrypted records started after format 2 (record hash v3).

## 0.4.0 - 2026-10-14

### Changed

- release reads release manifest v2: each file plain and compressed, its headers, and each page's reported-only policy. Key pages released before 0.4.0 carry manifest v1 and do not pass.
- release checks the production release record pinned in the checker, not the one a host names.

### Added

- --release-record <key>,<chain>,<contract> checks a staging release record; such a run never passes.

## 0.3.0 - 2026-10-09

### Added

- open: opens a Shared Record link on this machine, checks it against the public source, and shows the fields it reveals. --copy saves a kept copy, --html a report page.
- --key <path> checks an encrypted record's history (record-history-bundle/v3) with its record key; a copy made with keepCopy (pacspace-record-copy/v1) is checked with the key it carries.
- release: checks the key pages a host serves against the release record on the ledger.

## 0.2.0 - 2026-10-02

### Added

- --held-file <path> checks whether a verified entry names a file you hold; for a blinded entry, add --blinding <path>. Both files are read on this machine, as bytes. The report gains an optional heldFile field. Exit codes keep their meanings.
- Reads a record's seal history (record-seal-history/v1), a kept copy (record-link-copy/v1), a disclosure (record-disclosure/v1) and v2 history files: every seal, their order, that all of them are here, each revealed field against its seal, and the current seal against the public source.

## 0.1.1 - 2026-09-22

### Changed

- The counted sentence says what the check confirms and no more. "This record has 3 entries. All 3 are here, and all 3 match what was committed." replaces "All 3 match what was committed. Nothing is missing." (one entry: "It is here, and it matches what was committed."). The check confirms that every entry the record says it has is present and matches; it cannot confirm that nothing which should have been recorded is absent, and the old sentence read as that claim. The `--json` report's `sentences` change with it; the counts and the exit codes do not.

## 0.1.0 - 2026-09-18

### Added

- `pacspace-check <history.json>`: checks a PacSpace record history file on its own (fingerprint, layout against the published documents, every entry, completeness, the daily statement it carries) and against the public source (the record's current state and the batches its entries were committed in). `--fingerprint` compares the fingerprint printed on a statement with the file. `--offline` checks the file alone. `--full` reads every daily statement the public source carries so a daily statement that later statements have moved past can still be compared. `--json` prints the `pacspace-check-report/v1` document. Exit codes `0`, `1`, `2`, `3`.
- Library entry: `parseHistoryFile`, `checkHistory`, `renderReport`, and the report's sentence builders.
- The checker is the shared verifier the PacSpace Shared Record runs in the browser, bundled with `ethers` as its only dependency. It is the checker a printed statement names (records buyer posture plan, DfD-39 (A)).
