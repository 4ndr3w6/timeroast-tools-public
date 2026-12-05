/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_md4.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct sntp_ms_sha512
{
  u32 rid;
  u32 salt_buf[12];   // 48-byte NTP response, big-endian words

} sntp_ms_sha512_t;

typedef struct sntp_ms_sha512_tmp
{
  u64 K[8];           // SP800-108 KDF output (64 bytes), sha512 h[] layout

} sntp_ms_sha512_tmp_t;

KERNEL_FQ KERNEL_FA void m31350_init (KERN_ATTR_TMPS_ESALT (sntp_ms_sha512_tmp_t, sntp_ms_sha512_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * NThash = MD4 (UTF-16LE (password))   (NTOWFv1)
   */

  md4_ctx_t md4_ctx;

  md4_init   (&md4_ctx);
  md4_update_global_utf16le (&md4_ctx, pws[gid].i, pws[gid].pw_len);
  md4_final  (&md4_ctx);

  // md4_ctx.h[] holds the NThash as little-endian 32-bit values; the HMAC key
  // must be the raw NThash bytes as big-endian words, so swap each word.

  u32 key[4];

  key[0] = hc_swap32_S (md4_ctx.h[0]);
  key[1] = hc_swap32_S (md4_ctx.h[1]);
  key[2] = hc_swap32_S (md4_ctx.h[2]);
  key[3] = hc_swap32_S (md4_ctx.h[3]);

  /**
   * K = SP800-108 counter-mode, PRF = HMAC-SHA512, single block (L = 512 bits)
   *
   *   K = HMAC-SHA512 ( NThash,
   *         BE32(1) || "sntp-ms\0" || 0x00 || LE32(RID) || BE32(512) )
   *
   * fixed input = 21 bytes, laid out here as big-endian message words.
   */

  const u32 rid = esalt_bufs[DIGESTS_OFFSET_HOST].rid;

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];
  u32 w4[4];
  u32 w5[4];
  u32 w6[4];
  u32 w7[4];

  w0[0] = 0x00000001;                                 // BE32(counter = 1)
  w0[1] = 0x736e7470;                                 // "sntp"
  w0[2] = 0x2d6d7300;                                 // "-ms\0"
  w0[3] = (0x00u << 24)                               // SP800-108 0x00 separator
        | (( rid        & 0xff) << 16)                // LE32(RID) byte 0
        | (((rid >>  8) & 0xff) <<  8)                // LE32(RID) byte 1
        | (((rid >> 16) & 0xff)      );               // LE32(RID) byte 2
  w1[0] = (((rid >> 24) & 0xff) << 24)                // LE32(RID) byte 3
        | 0x00000002;                                 // the 0x02 is the 3rd byte of BE32(L=512)=00 00 02 00 at msg offset 19 (RID byte3 is the top byte, offset 16)
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0; w2[1] = 0; w2[2] = 0; w2[3] = 0;
  w3[0] = 0; w3[1] = 0; w3[2] = 0; w3[3] = 0;
  w4[0] = 0; w4[1] = 0; w4[2] = 0; w4[3] = 0;
  w5[0] = 0; w5[1] = 0; w5[2] = 0; w5[3] = 0;
  w6[0] = 0; w6[1] = 0; w6[2] = 0; w6[3] = 0;
  w7[0] = 0; w7[1] = 0; w7[2] = 0; w7[3] = 0;

  sha512_hmac_ctx_t kdf_ctx;

  sha512_hmac_init       (&kdf_ctx, key, 16);
  sha512_hmac_update_128 (&kdf_ctx, w0, w1, w2, w3, w4, w5, w6, w7, 21);
  sha512_hmac_final      (&kdf_ctx);

  tmps[gid].K[0] = kdf_ctx.opad.h[0];
  tmps[gid].K[1] = kdf_ctx.opad.h[1];
  tmps[gid].K[2] = kdf_ctx.opad.h[2];
  tmps[gid].K[3] = kdf_ctx.opad.h[3];
  tmps[gid].K[4] = kdf_ctx.opad.h[4];
  tmps[gid].K[5] = kdf_ctx.opad.h[5];
  tmps[gid].K[6] = kdf_ctx.opad.h[6];
  tmps[gid].K[7] = kdf_ctx.opad.h[7];
}

KERNEL_FQ KERNEL_FA void m31350_loop (KERN_ATTR_TMPS_ESALT (sntp_ms_sha512_tmp_t, sntp_ms_sha512_t))
{
  // single-block KDF + single HMAC: no iteration work
}

KERNEL_FQ KERNEL_FA void m31350_comp (KERN_ATTR_TMPS_ESALT (sntp_ms_sha512_tmp_t, sntp_ms_sha512_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u64 lid = get_local_id (0);

  /**
   * checksum = HMAC-SHA512 (K, salt48)
   *
   * K is the 64-byte KDF output; feed it as big-endian 32-bit words.
   */

  u32 key[16];

  key[ 0] = h32_from_64_S (tmps[gid].K[0]);
  key[ 1] = l32_from_64_S (tmps[gid].K[0]);
  key[ 2] = h32_from_64_S (tmps[gid].K[1]);
  key[ 3] = l32_from_64_S (tmps[gid].K[1]);
  key[ 4] = h32_from_64_S (tmps[gid].K[2]);
  key[ 5] = l32_from_64_S (tmps[gid].K[2]);
  key[ 6] = h32_from_64_S (tmps[gid].K[3]);
  key[ 7] = l32_from_64_S (tmps[gid].K[3]);
  key[ 8] = h32_from_64_S (tmps[gid].K[4]);
  key[ 9] = l32_from_64_S (tmps[gid].K[4]);
  key[10] = h32_from_64_S (tmps[gid].K[5]);
  key[11] = l32_from_64_S (tmps[gid].K[5]);
  key[12] = h32_from_64_S (tmps[gid].K[6]);
  key[13] = l32_from_64_S (tmps[gid].K[6]);
  key[14] = h32_from_64_S (tmps[gid].K[7]);
  key[15] = l32_from_64_S (tmps[gid].K[7]);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];
  u32 w4[4];
  u32 w5[4];
  u32 w6[4];
  u32 w7[4];

  w0[0] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 0];
  w0[1] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 1];
  w0[2] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 2];
  w0[3] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 3];
  w1[0] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 4];
  w1[1] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 5];
  w1[2] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 6];
  w1[3] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 7];
  w2[0] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 8];
  w2[1] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[ 9];
  w2[2] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[10];
  w2[3] = esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf[11];
  w3[0] = 0; w3[1] = 0; w3[2] = 0; w3[3] = 0;
  w4[0] = 0; w4[1] = 0; w4[2] = 0; w4[3] = 0;
  w5[0] = 0; w5[1] = 0; w5[2] = 0; w5[3] = 0;
  w6[0] = 0; w6[1] = 0; w6[2] = 0; w6[3] = 0;
  w7[0] = 0; w7[1] = 0; w7[2] = 0; w7[3] = 0;

  sha512_hmac_ctx_t ctx;

  sha512_hmac_init       (&ctx, key, 64);
  sha512_hmac_update_128 (&ctx, w0, w1, w2, w3, w4, w5, w6, w7, 48);
  sha512_hmac_final      (&ctx);

  const u64 a = ctx.opad.h[0];
  const u64 b = ctx.opad.h[1];

  const u32 r0 = l32_from_64_S (a);
  const u32 r1 = h32_from_64_S (a);
  const u32 r2 = l32_from_64_S (b);
  const u32 r3 = h32_from_64_S (b);

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
