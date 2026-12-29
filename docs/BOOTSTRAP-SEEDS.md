# KAT bootstrap seeds + peer-diversity gate (Phase 2 Sybil/eclipse)

Testnet only — mainnet not live. Consensus frozen. KAT-2026-002/028/056.

## Honest state

Exactly **one public P2P seed** exists: the AWS anchor
(`testnet-seed.8ie8ieengine.xyz:19333`, IP `3.143.3.104:19333` — same
box, not two seeds). gateway2/3 are **HTTP witnesses** behind
Cloudflare Tunnel; they are not P2P seeds and `addnode`-ing them does
nothing. The RAKs' P2P ports are LAN-only (`192.168.1.160`,
`192.168.1.223`). Bootstrap from outside Ivan's LAN is therefore a
single point of failure until a second public seed exists in another
failure domain — that needs Ivan hardware/account action
(port-forward 19333 to one RAK + DDNS, or a second cloud seed).
No config in this repo fakes that redundancy.

| Entry | Kind | Public | Role |
|---|---|---|---|
| testnet-seed.8ie8ieengine.xyz:19333 | P2P | yes | public seed (AWS anchor) |
| 3.143.3.104:19333 | P2P | yes | same anchor, IP fallback |
| gateway.8ie8ieengine.xyz | HTTP | yes | gateway1 primary (unsigned) |
| gateway2.8ie8ieengine.xyz | HTTP witness | yes | RAK Node1 — NOT a P2P seed |
| gateway3.8ie8ieengine.xyz | HTTP witness | yes | RAK Node2 — NOT a P2P seed |
| 192.168.1.160:19333 / 192.168.1.223:19333 | P2P LAN | no | RAK Node1/Node2, Ivan's LAN only |

## DNS seed plan (stub — NOT live)

`seed.8ie8ieengine.xyz` does not exist. Keep `dnsseed=0` until Ivan:
(1) brings up a second public P2P seed in a distinct failure domain,
(2) creates the DNS name with A records for both seeds, (3) runs a
crawler that keeps records fresh (only reachable, synced,
genesis-correct nodes). Phase 2 part 1 showed a failing DNS seed is
tolerated but clears vSeeds — shipping the name early hurts bootstrap.

## Peer-diversity (eclipse) gate

Peer count alone passed simulated eclipses (Phase 2 part 2). Gateways
now report `peerDiversity` in `/status` (and signed in `/witness` on
RAKs) computed from katd `getpeerinfo`: total/inbound/outbound,
distinct netgroups (IPv4 /16, IPv6 /32), largest netgroup, ASN
diversity when an asmap provides `mapped_as` (`asnKnown:false`
otherwise — ASN eclipse then UNVERIFIED, labeled), and honest
`seedSources` (1 today).

Clients recompute the verdict from the numbers (a supplied verdict
string is never trusted) and block value actions fail-closed unless:
total ≥ 2, distinct netgroups ≥ 2, direction diversity (≥1 outbound,
or seed role ≥3 inbound across ≥3 netgroups), no netgroup >75% of
peers (total ≥4), and ≥2 ASNs when ASN data is known. Missing
diversity (gateway pre-v2.2) is UNKNOWN and blocks exactly like
eclipse-risk. Deploy order: gateway v2.2 on RAKs + gateway1 first,
then clients — until then value actions block with the named reason.

Rollback: revert the client merge only with value actions manually
blocked; never restore count-only or fail-open gating.
