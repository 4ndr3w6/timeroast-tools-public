# timeroast-tools

Tooling and detection for the MS-SNTP / MS-NRPC credential-roasting family: **Timeroast** (both
authenticator forms), **DigestRoast** (the RPC sister), and **Trustroast** (trusts, inter-realm,
non-rotating targets), plus the cracking and detection that go with them.

## In short

[Read the writeup →](https://www.huntress.com/blog/detecting-timeroasting)

- A domain controller will hand out a crackable password hash for any computer or trust account
  with no login required. Modern Windows uses a newer hash format that older cracking tools can't
  read, so a weak account can look safe when it isn't.
- We reverse-engineered a fully patched Windows Server 2025 DC to recover that newer format,
  confirmed it against a live DC, and shipped a cracker plus reference code.
- Don't detect this by packet size — normal machines use the new format all the time. Instead,
  alert when a host asks the DC to sign for an account that isn't its own. That one check catches
  every variant, even a single packet.
- Only computer and trust accounts with weak or non-rotating passwords are at risk. Defender for
  Identity misses the sweep, so log time-sync (UDP/123) traffic to your DCs and alert on that mismatch.

## Layout
```
offense/
  timeroast.py     unauthenticated MS-SNTP collector, legacy (68B MD5) + extended (120B SHA-512)
  digestroast.py   MS-NRPC opnum 24 (admin-gated); same MD5 construction, hashcat 31300
  trustroast.py    trusts + machines: enumerate, triage (AZUREADSSOACC / pre2k / non-rotating / non-Windows),
                   roast via --udp / --ext / --rpc / --tgt, unauth --sweep, --follow, --pre2k, --targeted
cracking/
  m31350.py        reference + self-test oracle for $sntp-ms-sha512$ (extended form)
  module_31350.c   hashcat host-side module for mode 31350 (MIT)
  m31350-pure.cl   hashcat OpenCL kernel for mode 31350 (MIT)
  test-vectors.txt known-answer vectors (extended + DigestRoast)
detection/
  timeroast.rules          Suricata, volumetric + old-key + tool fingerprints
  digestroast.rules        Suricata, DCERPC opnum 24 / the Netlogon emitter family over SMB
  own-rid-check.md         the durable detector (Zeek/SIEM): is the RID the sender's own
  netlogon-pipe-credential-egress.md   DigestRoast/netsync credential-egress blind spot
docs/
  digestroast-bonus-section.md   the blog bonus section (DigestRoast)
```

## Hash formats and modes
| form | construction | hashcat |
|------|--------------|---------|
| timeroast legacy / DigestRoast | MD5(NThash \|\| salt) | 31300 (stock) |
| timeroast extended | SP800-108 KDF + HMAC-SHA512 | 31350 (custom module in cracking/) |
| inter-realm trust key (RC4) | kerberos referral TGT | 13100 (stock) |

## Dependencies
`pip install -r requirements.txt` (impacket, ldap3). OpenSSL 3 disables MD4; the tools ship a
pure-Python MD4 so NTLM binds and NT-hash math work regardless.

## Status / what still needs independent validation
- trustroast `--sweep` (unauth) and `--ext` (SHA-512 form): implemented, not yet independently validated.
- Telemetry matrix (4662 vs 5145): the control-vs-attack channel comparison is not yet measured
  end to end; see `detection/netlogon-pipe-credential-egress.md` for the method to run it yourself.

## Authorized use only
These are dual-use. Run only against systems you own or are authorized to test.
