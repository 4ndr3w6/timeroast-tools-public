# Log the Netlogon pipe (the DigestRoast / netsync credential-egress blind spot)

DCSync detection keys on **DRSUAPI** (event 4662 carrying the replication extended-right GUIDs, and
MDI's "Suspected DCSync"). A family of **MS-NRPC** opnums over `\PIPE\netlogon` pulls password-derived
credential material down a different interface and never touches DRSUAPI, so the DCSync-shaped signatures
do not fire.

## The emitter family (over \PIPE\netlogon)
- **24  NetrLogonComputeServerDigest**  - MD5(NThash || message), admin-gated (NetpAccessCheck2, access 0x10). DigestRoast.
- **25  NetrLogonComputeClientDigest**   - same gate; keyed by this DC's outgoing/trust secret.
- **31  NetrServerPasswordGet**          - machine NT-OWF, encrypted under the session key (netsync). Established secure channel.
- **42  NetrServerTrustPasswordsGet**    - current + previous NT-OWF (netsync). Established secure channel.
- **46  NetrServerGetTrustInfo**         - NT-OWF + trust info (netsync). Established secure channel.

24/25 hand back a crackable MAC (hashcat 31300); 31/42/46 hand back the hash directly. All ride the
Netlogon pipe, not DRSUAPI.

## What to log and watch
- **Event 5145** for `\PIPE\netlogon` (Detailed File Share auditing) - the named-pipe access the
  emitters ride on.
- **Microsoft-Windows-Netlogon/Operational** and the Netlogon ETW provider.
- Correlate against **absence** of 4662-with-replication-GUIDs: DCSync raises it, these do not.

## Honest framing (do not overstate)
The defensible claim is "these evade the DRSUAPI/4662 signatures a DCSync detection relies on," not
"invisible." Reading the secret can still leave other traces (a 4661, the pipe 5145, Netlogon logs).
**Measure it:** enable the full audit subcategories, run a DCSync as the control and an opnum-24 call as
the attack, and diff which channels fire. Then the "log the pipe" guidance ships with the event list
behind it.

## Why it is not an attack
Opnum 24/25 need Builtin\Administrators on the DC; 31/42/46 need an established machine secure channel.
If you can call them you already hold the domain and would DCSync the hash directly. The value here is
the detection blind spot, not a new attack. See ../offense/digestroast.py.
