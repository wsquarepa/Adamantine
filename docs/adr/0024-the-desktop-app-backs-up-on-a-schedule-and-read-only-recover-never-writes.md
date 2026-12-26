# The desktop app backs up on a schedule, and read-only recover never writes

3.x took a backup when each run ended. The desktop app runs for days, so it takes a backup:

- on close, only when the database's plaintext hash differs from the latest backup point's;
- every 60 minutes, under the same condition;
- before an import that replaces stored data, a passkey change, and a database replace, where a failure aborts the operation;
- on demand (Back up now).

Amendment proposed 2026-12-24, accepted when the owner merges it: the backup on close was unconditional. When nothing changed since the latest point, it made the user wait for a diff that stored the same content again, and each such point counted towards the next full base. The latest point already restores the state at close, so the purpose of the closing backup holds. The cost is that an unchanged close neither adds a second copy nor reads the base, so it does not notice a damaged or missing backup file; Verify does.

Closing the window, the macOS menu's Quit and SIGTERM or SIGINT all take the closing backup. A quit the platform starts (Dock Quit, logging out of macOS) skips it: GPUI gives quit observers 200 ms and cannot put the quit off. Taking it there needs a GPUI that can defer termination.

Periodic backups skip while a reply streams or a data operation runs. A data operation is a backup, a restore, a database replace, a passkey change, Rebuild index, an import commit, Verify, Export database, or a backup index read: the read that lists the points in Settings, and the open after unlock, which can resolve a re-key journal. `[backup] enabled` governs automatic backups only. A restore keeps exactly one safety copy of the replaced database, overwriting the previous one only after the new copy is written, instead of accumulating a full copy per restore. After unlock the app opens the backup index once, so an interrupted passkey change is resolved, or reported with its recovery steps, before the closing backup needs the index.

Opening the backup index for writing can resolve a re-key journal, migrate the index and save it. `admc recover list` and `verify` do not take the writer lock (ADR-0008), so they use a non-writing open that refuses, naming the writing opens that help, when the index is older than the current version. While a journal is pending `verify` refuses too, because the files then do not match the index, but `list` shows the points with a warning: the ids in the index stay right, and `restore`, which settles the change, needs one. That keeps them usable while the app runs without racing its backups. Taking the writer lock for them was rejected because it would break that promise. A configurable period and change counting were rejected: comparing the hash the backup already computes costs one replay of the database and needs no tracking.

A restore asks once and does not compare the backup with the live database: 4.0.0 creates every content table, and an older backup is refused (ADR-0009), so no backup it opens lacks one. The first later release that adds a content table must bring a guard back, because restoring a backup from before that table would silently discard its rows. That guard has to count, for each table the backup predates, the live rows a new database would not have, and refuse while any count is above zero, unless the user accepts the loss. The count is right only when every database is seeded with the same rows, so seeds use fixed ids, and the count leaves timestamps out: a built-in system prompt carries the time its database was made.
