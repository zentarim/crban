# Ban Set first, then Ban Ledger; lock per Instance

Ban and Unban apply the Ban Set Element change before the Ban Ledger write. If the Ban Set backend fails, the ledger is left unchanged and the run fails. If the Ban Set succeeds and SQLite fails, the run fails non-zero and the next run must tolerate or reconcile drift. Overlapping invocations of the same Instance are serialized with a file lock so Ban/Unban cannot interleave.

Ban Set Element changes are idempotent for drift: Ban treats an Element already present as success before the ledger upsert; Unban treats an Element already absent as success before writing Unban History (`ban_clock = -now`). Chosen so traffic enforcement leads persistence, accepting best-effort reconciliation over two-phase commit. Applies equally to Nft Set and Ipset realizations (ADR-0010).
