# Unban expired addresses before scanning the journal

Each timer run Unbans rows with `0 < ban_clock ≤ now` before counting journal matches and applying Bans. This keeps “currently banned” checks coherent and allows an address whose ban just expired to be Banned again in the same run if it still exceeds the occurrence threshold. Ban-then-Unban was rejected because it muddles expiry handling mid-run.
