# @pacspace-io/check

Checks a PacSpace record history file against the proof layer: the
independent infrastructure, outside PacSpace's control, where each record's
seals are committed. It runs without PacSpace. The file and the proof layer
are enough.

A printed statement from a PacSpace Shared Record names this checker. With
the history file the statement's reader downloaded and the fingerprint
printed on the statement, the check the statement describes can be run
again at any time, by anyone, without the link and without asking PacSpace
or the recording side.

## Run it

```
npx @pacspace-io/check history.json
```

With the fingerprint printed on the statement, so the checker also says
whether that statement was printed over this exact file:

```
npx @pacspace-io/check history.json --fingerprint 0x7079b0ac...
```

The output is a few labeled facts and then plain sentences:

```
Reference                    0x7777...7777
Fingerprint of this history  0x7079...820d
Exported                     2026-09-12T01:00:00.000Z (UTC)
Proof layer                  <the proof layer mirror the record names>

This record has 3 entries. All 3 are here, and all 3 match what was committed.
Compared with the proof layer for this record: it matches.
Where each entry was committed on the proof layer:
Entry 1: committed 11 September 2026, 23:58:07 UTC
  https://hashscan.io/mainnet/transaction/0x5d1c...9a3e
Entries 2 and 3: committed 12 September 2026, 00:41:19 UTC
  https://hashscan.io/mainnet/transaction/0x81f0...c27b
Daily statement of 12 September 2026 (UTC): matches.
The fingerprint you gave names this file.
The check shows the record is unchanged since it was committed. It does not show that what was recorded was true.
```

After a history file passes and matches the proof layer, the report lists
where each entry was committed: the time, and a link to the write. The
link opens that write on an explorer of the proof layer, which shows the
same time in your own time zone. `--json` carries the same in a `writes`
field. This is information only: when it cannot be read the report says
so, and the result and the exit code are what they were. `--no-lookup`
leaves it out, `--offline` never makes it, and `release` and `open` do
not make it.

## What it checks

1. The file against its own fingerprint. A history file carries the
   fingerprint of its contents; a file that was changed after it was
   exported no longer produces it, and the checker says so and stops.
2. Every entry against what was committed. Each entry carries the material
   that lets the checker recompute what was committed for it and compare.
3. Completeness. The record's own count says how many entries it has; the
   checker names any entry the file does not carry.
4. The record against the proof layer. Unless `--offline`, the checker
   reads the record's current state and the groups its entries were
   committed in from the proof layer and compares the file with them.
5. The daily statement. A history file carries the daily statement that
   covered it at export. When that statement is still the current one the
   file alone proves it; otherwise `--full` reads every daily statement the
   proof layer carries and compares. A daily statement that does not match
   fails the check.

When the check passes, the last sentence is the boundary of the check:
the check shows the record is unchanged since it was committed; it does
not show that what was recorded was true. When the check does not pass,
that sentence is not printed.

A seal history, saved from a Shared Record link, and a kept copy from its Keep a copy, are checked the same way. The check confirms the seals, their order and that all of them are here, and each revealed field against its entry's seal; --held-file checks a file against the fingerprints among the revealed fields.

--held-file checks whether a verified entry names a file you hold. For a blinded entry, add --blinding with the file's blinding file. Both files are read on this machine, as bytes.

## Open a link

npx @pacspace-io/check open asks for a Shared Record link, reads the record from the link's host, checks it against the proof layer and shows the fields the link reveals. If the link has an access code, it asks for that too. --copy saves a kept copy and --html saves the report as a page.

open names the address it reads the link from before it asks anything of it. A link on records.pacspace.io is read from https://app.pacspace.io. A link on any other address is read from that address, and open says it is not a PacSpace address before it asks for a code and again beside the result. The part of the link after # is never sent anywhere.

## A link to a list of records

A Shared Record link can show a list of records. The link's address names the list: a list that was changed, a record left out of it and a record served that is not on it all fail the check.

```
npx @pacspace-io/check open
```

For each record on the list, open checks every entry the link serves against what was committed, and the record's writes on the proof layer against those entries, back to the record's first write. The result says how many records match and names each one that does not match or was not checked. It never says every record matches while one was not checked. A record written to since the link served it is reported, and is not a failure.

The code is sent to the address open named, once. A code it refuses is not sent again, because five wrong codes stop the link's code for everyone.

`--full` reads each contract's whole log once and holds every record to it. It also shows a record that was set back to empty and written again before the first write the link serves, which the default read does not show. `--full` reads from a mirror, not `--rpc`.

`--copy <path>` keeps a copy of the link in a new file only you can read. It holds the fields the link reveals, in clear, and never the part of the link after #, the code or the link's handle. Check it again at any time:

```
npx @pacspace-io/check copy.json
npx @pacspace-io/check copy.json --link-file link.txt
```

The first checks every record against the proof layer. The second also holds the copy's list to the address of the link in link.txt, as open did. Neither asks anything of the link's host.

Exit codes for a list of records, or a copy of one: 0 every record matches; 1 the list or a record does not match; 3 the link or a record was not checked and none failed.

## An encrypted record, and a release

An encrypted record's history is checked with its record key: npx @pacspace-io/check history.json --key record-key.txt. A copy made with keepCopy carries its key and is checked like any history file.

npx @pacspace-io/check release checks the key pages a host serves against the release record PacSpace committed to the proof layer.

release reads each file three ways, as the host sends it, and checks each answer and its headers against the production release record pinned in the checker. It proves what the host served to this run, not what it serves anyone else.

--release-record <key>,<network>,<contract> checks a staging release record instead. Such a run never passes.

## Options

```
--fingerprint <0x...>  the fingerprint printed on a statement
--held-file <path>     check whether a verified entry names a file you hold
--blinding <path>      the blinding file for the file you hold, when its entry is blinded
--history <path>       the seal history or kept copy a disclosure is checked against
--key <path>           the record key for an encrypted history, read from this file (- for stdin)
--link-file <path>     open: read the link from this file instead of asking
                       copy of a link: compare its list with the address of the link in this file
--access-code-file <path>  open: read the access code from this file instead of asking
--copy <path>          open: save a kept copy of what the link shows to a new file
--html <path>          open: save the report as a page that opens without a network connection
--release-record <key>,<network>,<contract>  release: checks a staging release record; such a run never passes
--offline              check the file alone; do not read the proof layer
--source <url>         read the proof layer from this mirror
--rpc <url>            read the proof layer over JSON-RPC at this URL
--full                 also read every daily statement
                       list of records, or a copy of one: read each contract's whole log
--no-lookup            do not look up where each entry was committed
--timeout <ms>         network timeout per read (default 10000)
                       list of records: a read of the link's host (default 30000)
--json                 print the report as JSON
```

Exit codes: 0 the check passed as asked; 1 it did not, or the file you hold is not in it; 2 the history file, the link, a key, the file you hold, its blinding file or the arguments could not be used; 3 the proof layer or the link's host could not be reached. When more than one applies, 2 comes before 3, and 3 before 1.

For a list of records, or a copy of one: 3 also when a record was not checked, and 1 comes before 3, so a record that does not match is reported even when another was not checked.

## From code

```ts
import { readFile } from 'node:fs/promises';
import { checkHistory, parseHistoryFile, renderReport } from '@pacspace-io/check';

const bundle = parseHistoryFile(await readFile('history.json', 'utf8'));
const report = await checkHistory(bundle, { statementFingerprint: '0x7079b0ac...' });
console.log(renderReport(report));
if (report.exitCode !== 0) process.exitCode = report.exitCode;
```

`report` is a `pacspace-check-report/v1` document: the record's count and
the entries that matched, were missing, or did not match; whether the file
is intact; what the proof layer said; the daily statement's outcome; the
fingerprint comparison; and the sentences printed above. `passed` is true only when the report's `exitCode` is 0.

## What it needs

Node.js 20.19 or later, and the network, for the proof layer. open reads the record from the link's host, and release reads the key pages from the host it checks. Checking a file sends nothing to PacSpace. Where a record was committed is named inside the history
file; `--source` and `--rpc` point the checker at a mirror or endpoint of
your own. A redirect from a source is not followed. Pass the address it leads to; a source given as `http://` usually needs `https://`. When a report says the proof layer was not read because of its source, name another source, or read without a mirror with `--rpc <url>`. The same holds for `--rpc`: a redirect is not followed, and an answer larger than 1 MiB is not read. Reading a contract's whole log, as `--full` does, is given sixty times the timeout in all, ten minutes by default; a report that says its source did not finish in the time allowed can be run again with a larger `--timeout`. Over `--rpc` such a read goes through the chain from its first block, which on a public network takes far longer than that.

## License

MIT
