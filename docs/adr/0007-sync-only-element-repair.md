# Element repair is Sync-only; `exec` stays journal Ban/Unban

Superseded by ADR-0019 (`exec` restores missing Elements by diff).

`sync` Unbans expired Active Bans and ensures Elements for currently banned rows (`ban_clock > now`) without touching Ban Clock or `violations_count`. `exec` does not perform that ensure pass — a missing Element for a still-banned address stays missing until Sync (or expiry). Chosen so timer `exec` stays as fast as possible; operators run Sync after reboot or when the Ban Set may have been emptied. Rejected alternative: fold Element repair into every `exec` tick (automatic heal, but couples drift repair with the journal oneshot and costs work on every timer fire).
