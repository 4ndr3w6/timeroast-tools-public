# Cracking the extended Timeroast form ($sntp-ms-sha512$)

The **legacy** form (`$sntp-ms$`, MD5) and **DigestRoast** both crack with stock **hashcat -m 31300**
(needs a hashcat recent enough to include 31300; the legacy mode shipped after 6.2.5). The Kerberos
inter-realm **trust-key** roast (`$krb5tgs$23$`) cracks with **-m 13100**.

The **extended** form (`$sntp-ms-sha512$`, SP800-108 KDF + HMAC-SHA512) has **no stock mode**. This
folder ships the custom hashcat module (mode 31350) that cracks it.

## Files
- `m31350.py` - the self-test oracle / pure-Python reference. Generates a known hash.
- `m31350.py` doubles as the CPU reference cracker chain; `../offense/timeroast.py --ext --crack` uses the same math.
- `module_31350.c` - the host-side hashcat module (parses the token, sets
  DGST_SIZE_8_8, HASH_CATEGORY_NETWORK_PROTOCOL, OPTS_TYPE_PT_GENERATE_LE).
- `m31350-pure.cl` - the OpenCL kernel: MD4(UTF-16LE(pw)) ->
  HMAC-SHA512 KDF block -> HMAC-SHA512 over the 48-byte salt -> compare.
- `test-vectors.txt` - known-answer vectors to check any implementation.

## Build and self-test
Copy the three files (`module_31350.c`, `m31350-pure.cl`, `m31350.py`) into a hashcat source tree, then:

    make -j && tools/test.py -m 31350

The only thing that matters before any pull request is the self-test passing across single and multi
vectors at vector widths 1 and 4. The mode number 31350 is a placeholder until the maintainers assign one.

## The byte traps (each silently breaks a cracker)
- label is 8 bytes including the null, not the 7-char `sntp-ms`
- SP800-108 adds its own 0x00 separator after the label, so two nulls land in the fixed input
- counter and length are big-endian 32-bit, the RID context is little-endian 32-bit
- it is a KDF then an HMAC: two HMAC-SHA512 passes, not one
- the SP800-108 L value must land as the big-endian bytes 00 00 02 00 at the right offset
- the password decodes as real UTF-16LE
