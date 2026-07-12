# Debian package remove drops Ban Ledger

The operator `.deb` `postinst` creates empty `/etc/crban` and `/var/lib/crban` on configure. `postrm` deletes `/var/lib/crban` on `remove` and `purge`, and deletes `/etc/crban` only on `purge`. Upgrades must not touch either. Instance configs are treated as worth keeping across `apt remove`; Ban Ledger rows are IPv4/Violation state that Sync and later `exec` runs can rebuild, so retaining them on uninstall is not worth the surprise of leftover state under a removed package.
