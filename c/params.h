/*
 * NixWallet 128s signer parameters: final FIPS 205 SLH-DSA-SHA2-128s.
 *
 * n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4 (w=16), m=30.
 * Signature 7,856 B; public key 32 B (PK.seed || PK.root); secret key 64 B.
 *
 * Adapted from the SPHINCS+ reference C sources (MIT upstream; see
 * LICENSE.upstream) with the final FIPS 205 SHA2-128s parameter row. FIPS 205
 * ADRSc packing, MSB-first FORS indices, and SHA-256 tweakable hashes follow
 * the final standard. The 128s Solidity verifier lives in the separate
 * slh-dsa-sha2-128s-verifier repository.
 */
#ifndef SPX_PARAMS_H
#define SPX_PARAMS_H

#define SPX_NAMESPACE(s) SPX_##s

#define SPX_N 16
#define SPX_FULL_HEIGHT 63
#define SPX_D 7
#define SPX_FORS_HEIGHT 12
#define SPX_FORS_TREES 14
#define SPX_WOTS_W 16
#define SPX_SHA512 0
#define SPX_ADDR_BYTES 32

#define SPX_WOTS_LOGW 4
#define SPX_WOTS_LEN1 (8 * SPX_N / SPX_WOTS_LOGW)

#if SPX_N != 16
#error "SPX_WOTS_LEN2 precomputed for n=16"
#endif
/* len2 = ceil(log_w(len1 * (w-1))) = ceil(log_16(32*15)) = 3 */
#define SPX_WOTS_LEN2 3

#define SPX_WOTS_LEN (SPX_WOTS_LEN1 + SPX_WOTS_LEN2)
#define SPX_WOTS_BYTES (SPX_WOTS_LEN * SPX_N)
#define SPX_WOTS_PK_BYTES SPX_WOTS_BYTES

#define SPX_TREE_HEIGHT (SPX_FULL_HEIGHT / SPX_D)
#if SPX_TREE_HEIGHT * SPX_D != SPX_FULL_HEIGHT
#error "SPX_D must divide SPX_FULL_HEIGHT"
#endif

#define SPX_FORS_MSG_BYTES ((SPX_FORS_HEIGHT * SPX_FORS_TREES + 7) / 8)
#define SPX_FORS_BYTES ((SPX_FORS_HEIGHT + 1) * SPX_FORS_TREES * SPX_N)
#define SPX_FORS_PK_BYTES SPX_N

#define SPX_BYTES (SPX_N + SPX_FORS_BYTES + SPX_D * SPX_WOTS_BYTES + \
                   SPX_FULL_HEIGHT * SPX_N)
#define SPX_PK_BYTES (2 * SPX_N)
#define SPX_SK_BYTES (2 * SPX_N + SPX_PK_BYTES)

#include "sha2_offsets.h"

#endif
