/*
 * In-house SLH-DSA-SHA2-128s signer WASM API.
 *
 *   slh128s_keygen(seed48, pk32_out) -> 0, or -5 if a key is already loaded
 *   slh128s_sign_digest(digest32, optrand16, sig_out) -> 0
 *
 * The 32-byte digest is signed as FIPS 205 pure/empty-context message M:
 * the signer wraps it as M' = 0x00 || 0x00 || M. The secret key stays inside
 * the module; JS never receives it. One key per module instance.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#define KEEP EMSCRIPTEN_KEEPALIVE
#else
#define KEEP
#endif

#include "api.h"
#include "params.h"
#include "randombytes.h"

extern void set_rng_buffer(const unsigned char *buf, unsigned long long len);

static unsigned char g_sk[CRYPTO_SECRETKEYBYTES];
static int g_ready;

KEEP int slh128s_keygen(const unsigned char *seed48, unsigned char *pk32)
{
    if (seed48 == NULL || pk32 == NULL) return -1;
    if (g_ready) return -5;
    if (crypto_sign_seed_keypair(pk32, g_sk, seed48) != 0) return -1;
    g_ready = 1;
    return 0;
}

KEEP int slh128s_sign_digest(const unsigned char *digest32,
                             const unsigned char *optrand16,
                             unsigned char *sig)
{
    if (!g_ready || digest32 == NULL || optrand16 == NULL || sig == NULL) return -2;
    unsigned char m[34];
    m[0] = 0x00;
    m[1] = 0x00; /* FIPS 205 pure mode, empty context */
    memcpy(m + 2, digest32, 32);
    size_t siglen = 0;
    set_rng_buffer(optrand16, SPX_N);
    if (crypto_sign_signature(sig, &siglen, m, sizeof(m), g_sk) != 0) return -3;
    return siglen == SPX_BYTES ? 0 : -4;
}

/* Wipe the in-memory secret key and allow a fresh key in this instance. */
KEEP int slh128s_wipe(void)
{
    volatile unsigned char *p = g_sk;
    for (size_t i = 0; i < sizeof(g_sk); i++) p[i] = 0;
    g_ready = 0;
    return 0;
}

KEEP int slh128s_sig_bytes(void) { return SPX_BYTES; }
KEEP int slh128s_pk_bytes(void) { return SPX_PK_BYTES; }
KEEP int slh128s_sk_bytes(void) { return CRYPTO_SECRETKEYBYTES; }
