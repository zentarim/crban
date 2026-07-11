# crban does not create nftables objects

crban only adds and removes IPv4 elements in an existing set. The operator must create the `ip` family table, the set, and any chain/rule that matches that set. If the configured set is missing, the binary fails and exits non-zero rather than bootstrapping firewall policy. Chosen so crban stays a ban agent and firewall layout remains declarative and operator-owned.
