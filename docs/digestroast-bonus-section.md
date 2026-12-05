## Bonus: the same digest over a different pipe (DigestRoast)

While reversing the signing path, one detail stood out. The function that builds the legacy MD5 MAC, NetrLogonComputeServerDigest, is a documented MS-NRPC method (opnum 24), callable directly over the \PIPE\netlogon named pipe. Feed it a RID and a message, and the domain controller returns MD5(NThash, message) keyed by that account, the same construction timeroast collects over UDP. I will call this DigestRoast, and the honest framing matters up front: DigestRoast is a sister to timeroast, not a new attack.

The construction is byte for byte the legacy timeroast MAC. Reading NlComputeMd5Digest in netlogon.dll, the DC hashes the 16 byte NT hash first, then the caller supplied message, so the result is MD5(NThash followed by message). The MS-NRPC prose reads as if the message comes first, but the binary settles the order. Because the layout matches, a captured DigestRoast digest cracks with the existing hashcat mode 31300, with the chosen message sitting in the salt slot. There is no new module and no new crypto here.

Two things separate DigestRoast from timeroast. The transport is MS-NRPC over TCP 445 rather than MS-SNTP over UDP 123. The access requirement, which is the part that keeps DigestRoast from being an attack, is privileged: opnum 24 is gated by NetpAccessCheck2 for a desired access of 0x10, which requires Builtin\Administrators on the domain controller. Three live calls confirm the gate, with a null session and a low privileged user each returning 0x5 and a domain administrator returning 0x0. If you can already call opnum 24, you already hold the domain, and you would pull the hash with DCSync rather than crack a MAC. So DigestRoast earns a footnote, not a section of its own.

The reason a defender should still read this footnote is the pipe the credential travels down. DigestRoast returns password derived material over Netlogon, not over DRSUAPI. DCSync detection keys on directory replication, an event 4662 carrying the replication extended right GUIDs, and the Microsoft Defender for Identity "Suspected DCSync" logic watches that same interface. DigestRoast, together with its netsync relatives NetrServerPasswordGet, NetrServerTrustPasswordsGet, and NetrServerGetTrustInfo, pulls credential material down \PIPE\netlogon and never touches the replication interface, so the DCSync shaped signatures do not fire. The guidance is easy to state and rarely applied: log and watch the Netlogon pipe. A named pipe access event 5145 for \PIPE\netlogon, read alongside the Netlogon operational channel, sees a credential egress that replication auditing does not.

One honest caveat before you build on this. "No replication 4662" is defensible and is the part that matters for a DCSync detection, but that is not the same as invisible. Reading the account secret to build the digest can still leave other traces, so enable the full audit subcategories, run a DCSync as the control and an opnum 24 call as the attack, and compare which channels fire. The claim worth publishing is that DigestRoast evades the DRSUAPI signatures a DCSync detection relies on, and here is the pipe that sees the call, not that DigestRoast is invisible.

### Commands

DigestRoast a single machine or trust account. ServerName is the DC NetBIOS name, and an IP returns ERROR_INVALID_COMPUTERNAME.

```bash
python3 digestroast.py 'DOMAIN/administrator:Password1@dc01.example.com' --rid 1000 --server-name DC01
```

Sweep a RID range and collect the crackable lines. Machine and trust accounts answer, and user accounts return an error, so the output is already the roastable set.

```bash
python3 digestroast.py 'DOMAIN/administrator:Password1@dc01.example.com' --sweep 1000-2000 --server-name DC01
```

Crack the collected digests with the same mode the legacy form uses.

```bash
hashcat -m 31300 digests.txt wordlist.txt
```

Prove the construction yourself. Pull the account NT hash, recompute the digest, and compare it to the NewMessageDigest opnum 24 returned.

```bash
secretsdump.py 'DOMAIN/administrator:Password1@dc01.example.com' -just-dc-user 'DC01$'
python3 -c "import hashlib; print(hashlib.md5(bytes.fromhex('NTHASH_HERE') + b'DigestRoast').hexdigest())"
```
