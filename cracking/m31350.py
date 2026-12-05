#!/usr/bin/env python3
"""
m31350.py - self-test oracle / reference for the extended Timeroast hash
($sntp-ms-sha512$), the clearest statement of the algorithm in a few lines.

Construction (read off netlogon.dll NlGetKDFKey + NlComputeHMACMessageSignatureFromKey):
  NThash = MD4(UTF-16LE(password))
  K      = SP800-108 counter-mode, PRF HMAC-SHA512, single block (L=512):
             HMAC-SHA512(NThash, BE32(1) || "sntp-ms\\0" || 0x00 || LE32(RID) || BE32(512))
  digest = HMAC-SHA512(K, 48-byte NTP response)
Hash line: $sntp-ms-sha512$<RID>$<checksum_hex>$<salt_hex>   (hashcat mode 31350, placeholder number)

The byte traps, each of which silently breaks a cracker:
  - label is 8 bytes INCLUDING the null (not the 7-char "sntp-ms")
  - SP800-108 inserts its own 0x00 separator after the label, so TWO nulls land in the fixed input
  - counter and length are big-endian 32-bit, but the RID context is little-endian 32-bit
  - it is a KDF then an HMAC: two HMAC-SHA512 passes, not one HMAC over the message
"""
import hashlib
import hmac
import struct

LABEL = b"sntp-ms\x00"  # 8 bytes, trailing null INCLUDED


def _md4(data):
    # prefer a real MD4 if the platform still has it; else this file ships with none and relies on hashlib
    return hashlib.new("md4", data).digest()


def _nthash(word):
    return _md4(word.encode("utf-16-le"))  # NTOWFv1 = MD4(UTF-16LE(pw))


def _kdf(nt_hash, rid):  # SP800-108 CTR, PRF HMAC-SHA512, single block (L=512)
    fixed = struct.pack(">I", 1) + LABEL + b"\x00" + struct.pack("<I", rid) + struct.pack(">I", 512)
    #       BE32(counter=1)        label    0x00 sep   LE32(RID)              BE32(L=512)   <- the byte trap
    return hmac.new(nt_hash, fixed, hashlib.sha512).digest()


def _hash(word, salt_bin, rid):  # checksum = HMAC-SHA512(K, 48-byte NTP response)
    k = _kdf(_nthash(word), rid)
    checksum = hmac.new(k, salt_bin, hashlib.sha512).digest()
    return "$sntp-ms-sha512$%d$%s$%s" % (rid, checksum.hex(), salt_bin.hex())


if __name__ == "__main__":
    # known-answer vector (synthetic, safe to publish)
    pw = "Summer2026!"
    rid = 1104
    salt = bytes.fromhex(
        "1c0400e90000000800000291564d5450000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f")
    print(_hash(pw, salt, rid))
