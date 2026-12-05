# The own-RID check (the durable timeroast/trustroast detector)

Packet size is a baseline, not a signal. Modern Windows sends the 120-byte extended form as normal time
sync, and the public tools emit only 68-byte legacy, so which size is anomalous depends on your fleet.
Do not alert on size alone.

The signal that holds for both forms and even a single packet: **a legitimate member only ever asks the
DC to sign for its own machine account.** For each authenticated NTP request to a DC (dsize > 56 on
UDP/123, client mode 3), pull the RID from offset 48, resolve the source IP to a computer account (DHCP
or DNS, then LDAP to its objectSid and RID), and alert when the requested RID is not the source's own.
That catches a single packet, a slow one-RID-at-a-time sweep, and both authenticator forms, and it does
not depend on which size your fleet treats as normal. Do this in Zeek or your SIEM, not Suricata, because
it needs an IP-to-account mapping Suricata does not have.

## Telemetry that sees it (the request leaves no authentication event)
The targeted accounts never log on, so there is no 4768/4769/4624/4776 and nothing for identity analytics
(MDI) to key on. But the request is a packet and a connection:
- DC Windows Filtering Platform audit, **event 5156**, logs w32time accepting the UDP/123 connection
  (when the Filtering Platform Connection subcategory is enabled).
- Host EDR sees the network connection. There is a public Sentinel detection counting UDP/123 per source
  over DeviceNetworkEvents (SlimKQL).
- On the attacker's host, any process other than the time service sending UDP/123 to a DC is high-signal.

## What MDI does and does not catch
MDI's "Suspicious SAM Account Name Change" (xdr_SuspiciousChangeOfSamName) fires on a sAMAccountName
change, the fingerprint of the *targeted* variant (a DA flips a user into a machine-looking account so
the DC will sign for it, then reverts). It does not see the unauthenticated RID sweep of real computer
accounts, because that touches no directory object. One clause of its description is wrong: timeroasting
cracks a password offline, it does not brute-force or replay Kerberos tickets. The attribution is fair;
the coverage is only for the loud, privileged variant.
