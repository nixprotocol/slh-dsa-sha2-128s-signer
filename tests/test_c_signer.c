/*
 * Native C tests for the 128s signer's SHA-256 boundary handling, top-layer
 * tree cache differential equivalence, cache fallbacks, multi-key process
 * behaviour, NIST ACVP SLH-DSA-SHA2-128s conformance (keyGen, sigGen, sigVer,
 * including the exact pure/empty-context envelope), and the WASM wrapper API
 * compiled natively. Run through `scripts/test-c.mjs`, which compiles this
 * file, generates acvp_vectors.h from tests/vectors/slh-dsa-sha2-128s-acvp.json,
 * and checks the printed SHA-256/MGF1 outputs against Node's crypto module.
 *
 * Output protocol (parsed by scripts/test-c.mjs):
 *   HASH <label> <input-hex> <digest-hex>
 *   MGF1 <outlen> <seed-hex> <out-hex>
 *   ACVP_KEYGEN <tcId> PASS|FAIL
 *   ACVP_SIGGEN <tgId>/<tcId> PASS|FAIL
 *   ACVP_PURE_EMPTY <tgId>/<tcId> PASS|FAIL
 *   ACVP_SIGVER <tgId>/<tcId> PASS|FAIL
 *   ACVP_WRAPPER_ENVELOPE PASS|FAIL
 *   <TEST NAME> PASS|FAIL
 *   ALL C TESTS PASSED
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "address.h"
#include "api.h"
#include "context.h"
#include "hash.h"
#include "merkle.h"
#include "params.h"
#include "randombytes.h"
#include "sha2.h"
#include "top_tree_cache.h"

#include "acvp_vectors.h"

extern void set_rng_buffer(const unsigned char *buf, unsigned long long len);

/* Public WASM API entry points from c/slh128s_wasm.c, exercised natively. */
extern int slh128s_keygen(const unsigned char *seed48, unsigned char *pk32);
extern int slh128s_sign_digest(const unsigned char *digest32,
                               const unsigned char *optrand16,
                               unsigned char *sig);
extern int slh128s_wipe(void);

static void print_hex(const unsigned char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
}

static void emit_hash(const char *label, const unsigned char *input, size_t len,
                      const unsigned char *digest)
{
    printf("HASH %s ", label);
    print_hex(input, len);
    printf(" ");
    print_hex(digest, 32);
    printf("\n");
}

static void emit_hash_split(const char *prefix, size_t len, int variant,
                            const unsigned char *input, const unsigned char *digest)
{
    char label[64];
    if (variant == 0) snprintf(label, sizeof(label), "%s_%zu", prefix, len);
    else snprintf(label, sizeof(label), "%s_v%d_%zu", prefix, variant, len);
    emit_hash(label, input, len, digest);
}

static void fill_bytes(unsigned char *buf, size_t len, unsigned seed)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)((i * 131u + seed * 17u + 3u) & 0xffu);
    }
}

static void sha256_boundary_tests(void)
{
    static const size_t lengths[] = {
        0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 246, 582, 1024
    };
    unsigned char buf[1024];
    unsigned char out[32];
    uint8_t state[40];

    for (size_t k = 0; k < sizeof(lengths) / sizeof(lengths[0]); k++) {
        size_t len = lengths[k];
        fill_bytes(buf, len, (unsigned)len);

        /* One-shot sha256(). */
        sha256(out, buf, len);
        emit_hash_split("oneshot", len, 0, buf, out);

        /* fully finalize path with zero full blocks absorbed. */
        sha256_inc_init(state);
        sha256_inc_finalize(out, state, buf, len);
        emit_hash_split("inc0", len, 0, buf, out);

        if (len >= 64) {
            /* 64-byte block absorbed incrementally, remainder finalized. */
            sha256_inc_init(state);
            sha256_inc_blocks(state, buf, 1);
            sha256_inc_finalize(out, state, buf + 64, len - 64);
            emit_hash_split("inc64", len, 0, buf, out);

            /* All full blocks absorbed incrementally, remainder finalized. */
            size_t full = len / 64;
            sha256_inc_init(state);
            sha256_inc_blocks(state, buf, full);
            sha256_inc_finalize(out, state, buf + full * 64, len - full * 64);
            emit_hash_split("incfull", len, 0, buf, out);
        }
        if (len >= 128) {
            sha256_inc_init(state);
            sha256_inc_blocks(state, buf, 2);
            sha256_inc_finalize(out, state, buf + 128, len - 128);
            emit_hash_split("inc128", len, 0, buf, out);
        }
    }

    /* Seeded state after a fixed 64-byte prefix (mirrors thash/prf_addr). */
    static const size_t suffix_lengths[] = {
        0, 1, 38, 54, 55, 56, 57, 63, 64, 65, 119, 120, 246, 582
    };
    unsigned char prefix[64];
    unsigned char combined[64 + 1024];
    fill_bytes(prefix, sizeof(prefix), 0xB1u);
    memcpy(combined, prefix, sizeof(prefix));
    for (size_t k = 0; k < sizeof(suffix_lengths) / sizeof(suffix_lengths[0]); k++) {
        size_t len = suffix_lengths[k];
        unsigned char *suffix = combined + sizeof(prefix);
        fill_bytes(suffix, len, (unsigned)len);
        sha256_inc_init(state);
        sha256_inc_blocks(state, prefix, 1);
        sha256_inc_finalize(out, state, suffix, len);
        char label[64];
        snprintf(label, sizeof(label), "seeded_%zu", len);
        emit_hash(label, combined, sizeof(prefix) + len, out);
    }

    /* MGF1 uses a 68-byte input (>64) and multi-block outputs. */
    unsigned char seed68[68];
    unsigned char mgf_out[100];
    fill_bytes(seed68, sizeof(seed68), 0x5Au);
    mgf1_256(mgf_out, 30, seed68, sizeof(seed68));
    printf("MGF1 30 ");
    print_hex(seed68, sizeof(seed68));
    printf(" ");
    print_hex(mgf_out, 30);
    printf("\n");
    mgf1_256(mgf_out, 100, seed68, sizeof(seed68));
    printf("MGF1 100 ");
    print_hex(seed68, sizeof(seed68));
    printf(" ");
    print_hex(mgf_out, 100);
    printf("\n");
}

static void init_ctx(spx_ctx *ctx, unsigned seed)
{
    memset(ctx, 0, sizeof(*ctx));
    fill_bytes(ctx->sk_seed, SPX_N, seed);
    fill_bytes(ctx->pub_seed, SPX_N, seed + 1u);
    initialize_hash_function(ctx);
}

static void init_top_addrs(uint32_t wots_addr[8], uint32_t tree_addr[8])
{
    memset(wots_addr, 0, 8 * sizeof(uint32_t));
    memset(tree_addr, 0, 8 * sizeof(uint32_t));
    set_layer_addr(wots_addr, SPX_D - 1);
    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_layer_addr(tree_addr, SPX_D - 1);
    set_tree_addr(tree_addr, 0);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
}

static int compare_merkle(int idx, const spx_ctx *ctx, const unsigned char msg[SPX_N])
{
    enum { SIG_BYTES = SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N };
    unsigned char sig_cached[SIG_BYTES];
    unsigned char sig_plain[SIG_BYTES];
    unsigned char root_cached[SPX_N];
    unsigned char root_plain[SPX_N];
    uint32_t wots_addr[8];
    uint32_t tree_addr[8];

    memcpy(root_cached, msg, SPX_N);
    memcpy(root_plain, msg, SPX_N);
    init_top_addrs(wots_addr, tree_addr);
    merkle_sign_top_cached(sig_cached, root_cached, ctx, wots_addr, tree_addr,
                           (uint32_t)idx);
    init_top_addrs(wots_addr, tree_addr);
    merkle_sign(sig_plain, root_plain, ctx, wots_addr, tree_addr, (uint32_t)idx);

    return memcmp(sig_cached, sig_plain, SIG_BYTES) == 0 &&
           memcmp(root_cached, root_plain, SPX_N) == 0;
}

static void top_cache_tests(void)
{
    spx_ctx ctx;
    unsigned char msg[SPX_N];
    fill_bytes(msg, sizeof(msg), 0x33u);

    /* 1. Fallback when the cache has not been built yet (fresh process). */
    init_ctx(&ctx, 0x21u);
    if (!compare_merkle(7, &ctx, msg)) {
        printf("FALLBACK_NOCACHE FAIL\n");
        exit(1);
    }
    printf("FALLBACK_NOCACHE PASS\n");

    /* Build key A / cache A. */
    unsigned char seed_a[CRYPTO_SEEDBYTES];
    unsigned char seed_b[CRYPTO_SEEDBYTES];
    unsigned char pk_a[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk_a[CRYPTO_SECRETKEYBYTES];
    unsigned char pk_b[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk_b[CRYPTO_SECRETKEYBYTES];
    fill_bytes(seed_a, sizeof(seed_a), 0xA1u);
    fill_bytes(seed_b, sizeof(seed_b), 0xB2u);
    crypto_sign_seed_keypair(pk_a, sk_a, seed_a);

    spx_ctx ctx_a;
    memset(&ctx_a, 0, sizeof(ctx_a));
    memcpy(ctx_a.sk_seed, sk_a, SPX_N);
    memcpy(ctx_a.pub_seed, sk_a + 2 * SPX_N, SPX_N);
    initialize_hash_function(&ctx_a);

    /* 2. Cached vs uncached top-layer signature for boundary + sampled leaves. */
    static const int leaf_indices[] = {
        0, 1, 2, 3, 63, 64, 127, 128, 255, 256, 257,
        383, 384, 508, 509, 510, 511,
        7, 45, 99, 150, 200, 233, 300, 333, 377, 400, 444, 477, 490, 500, 504, 506
    };
    for (size_t i = 0; i < sizeof(leaf_indices) / sizeof(leaf_indices[0]); i++) {
        unsigned char leaf_msg[SPX_N];
        fill_bytes(leaf_msg, sizeof(leaf_msg), (unsigned)leaf_indices[i] + 0x100u);
        if (!compare_merkle(leaf_indices[i], &ctx_a, leaf_msg)) {
            printf("DIFFCACHE %d FAIL\n", leaf_indices[i]);
            exit(1);
        }
    }
    printf("DIFFCACHE %zu PASS\n", sizeof(leaf_indices) / sizeof(leaf_indices[0]));

    /* 3. Leaf-mismatch fallback: cache holds key A, sign with a different ctx.
       The recomputed leaf for ctx B differs from the cached key-A leaf, so
       merkle_sign_top_cached() must fall back to merkle_sign() and match it. */
    spx_ctx ctx_b;
    init_ctx(&ctx_b, 0x55u);
    if (!compare_merkle(5, &ctx_b, msg)) {
        printf("FALLBACK_LEAF_MISMATCH FAIL\n");
        exit(1);
    }
    printf("FALLBACK_LEAF_MISMATCH PASS\n");

    /* 4. Multi-key process: keygen A, sign A, keygen B, sign A again (cache
          mismatch forces fallback) and sign B; all signatures must verify and
          the two A signatures must be byte-identical (same optrand). */
    unsigned char m[34];
    m[0] = 0x00;
    m[1] = 0x00;
    fill_bytes(m + 2, 32, 0x77u);
    unsigned char optrand[SPX_N];
    fill_bytes(optrand, sizeof(optrand), 0x99u);
    unsigned char sig_a1[CRYPTO_BYTES];
    unsigned char sig_a2[CRYPTO_BYTES];
    unsigned char sig_b[CRYPTO_BYTES];
    size_t siglen = 0;

    /* Cache currently holds A (built above); make sure it still does by
       rebuilding key A? keygen rejects? In the generic C API keygen can be
       called again. We saved sk_a; cache A is still installed from keygen A. */
    set_rng_buffer(optrand, SPX_N);
    if (crypto_sign_signature(sig_a1, &siglen, m, sizeof(m), sk_a) != 0 ||
        siglen != CRYPTO_BYTES) {
        printf("MULTIKEY FAIL (sign A1)\n");
        exit(1);
    }
    if (crypto_sign_verify(sig_a1, siglen, m, sizeof(m), pk_a) != 0) {
        printf("MULTIKEY FAIL (verify A1)\n");
        exit(1);
    }

    crypto_sign_seed_keypair(pk_b, sk_b, seed_b); /* replaces cache with B */

    set_rng_buffer(optrand, SPX_N);
    if (crypto_sign_signature(sig_a2, &siglen, m, sizeof(m), sk_a) != 0 ||
        siglen != CRYPTO_BYTES) {
        printf("MULTIKEY FAIL (sign A2)\n");
        exit(1);
    }
    if (crypto_sign_verify(sig_a2, siglen, m, sizeof(m), pk_a) != 0) {
        printf("MULTIKEY FAIL (verify A2)\n");
        exit(1);
    }
    if (memcmp(sig_a1, sig_a2, CRYPTO_BYTES) != 0) {
        printf("MULTIKEY FAIL (A signatures differ after keygen B)\n");
        exit(1);
    }

    set_rng_buffer(optrand, SPX_N);
    if (crypto_sign_signature(sig_b, &siglen, m, sizeof(m), sk_b) != 0 ||
        siglen != CRYPTO_BYTES) {
        printf("MULTIKEY FAIL (sign B)\n");
        exit(1);
    }
    if (crypto_sign_verify(sig_b, siglen, m, sizeof(m), pk_b) != 0) {
        printf("MULTIKEY FAIL (verify B)\n");
        exit(1);
    }
    printf("MULTIKEY PASS\n");
}

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *hex_decode(const char *hex, size_t *out_len)
{
    size_t n = (hex == NULL) ? 0 : strlen(hex);
    if (n % 2 != 0) {
        fprintf(stderr, "odd-length hex string\n");
        exit(1);
    }
    unsigned char *buf = malloc(n / 2 + 1);
    if (buf == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(1);
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble((unsigned char)hex[2 * i]);
        int lo = hex_nibble((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "invalid hex string\n");
            exit(1);
        }
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return buf;
}

/* FIPS 205 external pure envelope: 0x00 || len(ctx) || ctx || M. */
static unsigned char *wrap_pure_message(const unsigned char *ctx, size_t ctx_len,
                                        const unsigned char *msg, size_t msg_len,
                                        size_t *out_len)
{
    if (ctx_len > 255) {
        fprintf(stderr, "context length exceeds 255 bytes\n");
        exit(1);
    }
    size_t len = 2 + ctx_len + msg_len;
    unsigned char *out = malloc(len + 1);
    if (out == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(1);
    }
    out[0] = 0x00;
    out[1] = (unsigned char)ctx_len;
    if (ctx_len > 0) memcpy(out + 2, ctx, ctx_len);
    if (msg_len > 0) memcpy(out + 2 + ctx_len, msg, msg_len);
    *out_len = len;
    return out;
}

static int acvp_keygen_tests(void)
{
    int failures = 0;
    for (size_t i = 0; i < ACVP_KEYGEN_COUNT; i++) {
        const acvp_keygen_vector *v = &ACVP_KEYGEN[i];
        size_t seed_len = 0, sk_len = 0, pk_len = 0;
        unsigned char *seed = hex_decode(v->seed, &seed_len);
        unsigned char *exp_sk = hex_decode(v->sk, &sk_len);
        unsigned char *exp_pk = hex_decode(v->pk, &pk_len);
        int ok = seed_len == CRYPTO_SEEDBYTES &&
                 sk_len == CRYPTO_SECRETKEYBYTES &&
                 pk_len == CRYPTO_PUBLICKEYBYTES;

        unsigned char pk[CRYPTO_PUBLICKEYBYTES];
        unsigned char sk[CRYPTO_SECRETKEYBYTES];
        if (ok) {
            if (crypto_sign_seed_keypair(pk, sk, seed) != 0 ||
                memcmp(pk, exp_pk, pk_len) != 0 ||
                memcmp(sk, exp_sk, sk_len) != 0) {
                ok = 0;
            }
        }

        /* Exercise the public WASM wrapper's keygen entry point natively. */
        if (ok) {
            unsigned char wrapper_pk[CRYPTO_PUBLICKEYBYTES];
            if (slh128s_wipe() != 0 ||
                slh128s_keygen(seed, wrapper_pk) != 0 ||
                memcmp(wrapper_pk, exp_pk, pk_len) != 0 ||
                slh128s_keygen(seed, wrapper_pk) != -5) {
                ok = 0;
            }
        }

        printf("ACVP_KEYGEN %u %s\n", v->tc_id, ok ? "PASS" : "FAIL");
        if (!ok) failures++;
        free(seed);
        free(exp_sk);
        free(exp_pk);
    }
    slh128s_wipe();
    return failures;
}

static int acvp_siggen_tests(void)
{
    int failures = 0;
    for (size_t i = 0; i < ACVP_SIGGEN_COUNT; i++) {
        const acvp_siggen_vector *v = &ACVP_SIGGEN[i];
        size_t sk_len = 0, msg_len = 0, exp_sig_len = 0;
        size_t ctx_len = 0, rand_len = 0;
        unsigned char *sk = hex_decode(v->sk, &sk_len);
        unsigned char *msg = hex_decode(v->message, &msg_len);
        unsigned char *exp_sig = hex_decode(v->signature, &exp_sig_len);
        unsigned char *ctx = NULL;
        unsigned char *add_rand = NULL;
        if (v->external_pure) ctx = hex_decode(v->context, &ctx_len);
        if (!v->deterministic) {
            add_rand = hex_decode(v->additional_randomness, &rand_len);
        }

        int ok = sk_len == CRYPTO_SECRETKEYBYTES &&
                 exp_sig_len == CRYPTO_BYTES &&
                 (!v->external_pure || ctx_len <= 255) &&
                 (v->deterministic || rand_len == SPX_N);

        size_t m_len = 0;
        unsigned char *m = NULL;
        unsigned char optrand[SPX_N];
        unsigned char sig[CRYPTO_BYTES];
        size_t siglen = 0;

        if (ok) {
            if (v->external_pure) {
                m = wrap_pure_message(ctx, ctx_len, msg, msg_len, &m_len);
            } else {
                m_len = msg_len;
                m = malloc(m_len + 1);
                if (m == NULL) {
                    fprintf(stderr, "out of memory\n");
                    exit(1);
                }
                if (m_len > 0) memcpy(m, msg, m_len);
            }
            if (v->deterministic) {
                /* FIPS 205 deterministic signing sets opt_rand = PK.seed. */
                memcpy(optrand, sk + 2 * SPX_N, SPX_N);
            } else {
                memcpy(optrand, add_rand, SPX_N);
            }

            set_rng_buffer(optrand, SPX_N);
            if (crypto_sign_signature(sig, &siglen, m, m_len, sk) != 0 ||
                siglen != CRYPTO_BYTES ||
                memcmp(sig, exp_sig, CRYPTO_BYTES) != 0) {
                ok = 0;
            }

            const unsigned char *pk = sk + 2 * SPX_N;
            if (crypto_sign_verify(exp_sig, exp_sig_len, m, m_len, pk) != 0) {
                ok = 0;
            }

            /* The pure/empty-context envelope is mandatory: the signature
               must not verify under the bare message without 0x00 0x00. */
            if (v->external_pure && ctx_len == 0) {
                if (crypto_sign_verify(exp_sig, exp_sig_len, msg, msg_len, pk) == 0) {
                    ok = 0;
                }
            }
        }

        printf("ACVP_SIGGEN %u/%u %s\n", v->tg_id, v->tc_id, ok ? "PASS" : "FAIL");
        if (v->external_pure && ctx_len == 0) {
            printf("ACVP_PURE_EMPTY %u/%u %s\n", v->tg_id, v->tc_id,
                   ok ? "PASS" : "FAIL");
        }
        if (!ok) failures++;
        free(sk);
        free(msg);
        free(exp_sig);
        free(ctx);
        free(add_rand);
        free(m);
    }
    return failures;
}

static int acvp_sigver_tests(void)
{
    int failures = 0;
    for (size_t i = 0; i < ACVP_SIGVER_COUNT; i++) {
        const acvp_sigver_vector *v = &ACVP_SIGVER[i];
        size_t pk_len = 0, sig_len = 0, msg_len = 0, ctx_len = 0;
        unsigned char *pk = hex_decode(v->pk, &pk_len);
        unsigned char *sig = hex_decode(v->signature, &sig_len);
        unsigned char *msg = hex_decode(v->message, &msg_len);
        unsigned char *ctx = NULL;
        if (v->external_pure) ctx = hex_decode(v->context, &ctx_len);

        int ok = pk_len == CRYPTO_PUBLICKEYBYTES &&
                 (!v->external_pure || ctx_len <= 255);
        size_t m_len = 0;
        unsigned char *m = NULL;
        if (ok) {
            if (v->external_pure) {
                m = wrap_pure_message(ctx, ctx_len, msg, msg_len, &m_len);
            } else {
                m_len = msg_len;
                m = malloc(m_len + 1);
                if (m == NULL) {
                    fprintf(stderr, "out of memory\n");
                    exit(1);
                }
                if (m_len > 0) memcpy(m, msg, m_len);
            }
            int rc = crypto_sign_verify(sig, sig_len, m, m_len, pk);
            if (v->expected_pass ? (rc != 0) : (rc == 0)) {
                ok = 0;
            }
        }

        printf("ACVP_SIGVER %u/%u %s\n", v->tg_id, v->tc_id, ok ? "PASS" : "FAIL");
        if (!ok) failures++;
        free(pk);
        free(sig);
        free(msg);
        free(ctx);
        free(m);
    }
    return failures;
}

/* Exercises the public WASM wrapper natively against the exact pure/empty-
   context digest envelope: slh128s_sign_digest(digest32, optrand16) signs
   M' = 0x00 0x00 || digest32. The expected signature is an independently
   generated (OpenSSL 3.5.9 deterministic) FIPS 205 KAT for ACVP keyGen tcId 1. */
static int acvp_wrapper_envelope_test(void)
{
    const acvp_envelope_kat *kat = &ACVP_ENVELOPE_KAT;
    const acvp_keygen_vector *key = NULL;
    for (size_t i = 0; i < ACVP_KEYGEN_COUNT; i++) {
        if (ACVP_KEYGEN[i].tc_id == kat->keygen_tc_id) {
            key = &ACVP_KEYGEN[i];
            break;
        }
    }
    if (key == NULL) {
        fprintf(stderr, "missing keyGen vector for envelope KAT\n");
        exit(1);
    }

    size_t seed_len = 0, digest_len = 0, optrand_len = 0, exp_sig_len = 0;
    size_t pk_len = 0;
    unsigned char *seed = hex_decode(key->seed, &seed_len);
    unsigned char *digest = hex_decode(kat->digest, &digest_len);
    unsigned char *optrand = hex_decode(kat->optrand, &optrand_len);
    unsigned char *exp_sig = hex_decode(kat->signature, &exp_sig_len);
    unsigned char *exp_pk = hex_decode(key->pk, &pk_len);

    int ok = seed_len == CRYPTO_SEEDBYTES &&
             digest_len == 32 &&
             optrand_len == SPX_N &&
             exp_sig_len == CRYPTO_BYTES &&
             pk_len == CRYPTO_PUBLICKEYBYTES;

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sig[CRYPTO_BYTES];
    unsigned char m[34];
    if (ok) {
        if (slh128s_wipe() != 0 ||
            slh128s_keygen(seed, pk) != 0 ||
            memcmp(pk, exp_pk, pk_len) != 0 ||
            slh128s_sign_digest(digest, optrand, sig) != 0 ||
            memcmp(sig, exp_sig, CRYPTO_BYTES) != 0) {
            ok = 0;
        }
        m[0] = 0x00;
        m[1] = 0x00;
        memcpy(m + 2, digest, 32);
        if (ok && crypto_sign_verify(sig, CRYPTO_BYTES, m, sizeof(m), pk) != 0) {
            ok = 0;
        }
        /* Randomized optrand must change the signature but stay valid. */
        unsigned char rnd_optrand[SPX_N];
        memcpy(rnd_optrand, optrand, SPX_N);
        rnd_optrand[0] ^= 0x01;
        unsigned char sig2[CRYPTO_BYTES];
        if (ok) {
            if (slh128s_sign_digest(digest, rnd_optrand, sig2) != 0 ||
                memcmp(sig2, exp_sig, CRYPTO_BYTES) == 0 ||
                crypto_sign_verify(sig2, CRYPTO_BYTES, m, sizeof(m), pk) != 0) {
                ok = 0;
            }
        }
        /* After wipe, signing is refused until a new key is loaded. */
        if (slh128s_wipe() != 0 ||
            slh128s_sign_digest(digest, optrand, sig) != -2) {
            ok = 0;
        }
    }

    printf("ACVP_WRAPPER_ENVELOPE %s\n", ok ? "PASS" : "FAIL");
    free(seed);
    free(digest);
    free(optrand);
    free(exp_sig);
    free(exp_pk);
    return ok ? 0 : 1;
}

int main(void)
{
    sha256_boundary_tests();
    top_cache_tests();

    int failures = 0;
    failures += acvp_keygen_tests();
    failures += acvp_siggen_tests();
    failures += acvp_sigver_tests();
    failures += acvp_wrapper_envelope_test();
    if (failures != 0) {
        printf("ACVP FAILURES %d\n", failures);
        return 1;
    }

    printf("ALL C TESTS PASSED\n");
    return 0;
}
