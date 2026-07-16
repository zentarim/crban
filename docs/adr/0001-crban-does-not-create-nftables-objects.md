# crban does not create Ban Set or firewall policy objects

crban only adds and removes IPv4 Elements in an existing Ban Set (Nft Set or Ipset). The operator must create that Ban Set and any chain/rule that matches it for drop/reject. If the configured Ban Set is missing or (for Ipset) is the wrong type/family or has timeout, counters, or skbinfo, the binary fails and exits non-zero rather than bootstrapping firewall policy. Chosen so crban stays a ban agent and firewall layout remains declarative and operator-owned.
