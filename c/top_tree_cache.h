#ifndef SPX_TOP_TREE_CACHE_H
#define SPX_TOP_TREE_CACHE_H

#include <stdint.h>

#include "params.h"
#include "context.h"

/*
 * Cache for the single fixed XMSS tree at the top layer.
 *
 * At layer SPX_D - 1 the tree address is always 0: the 54-bit idx_tree from
 * H_msg is consumed by the SPX_TREE_HEIGHT = 9-bit shifts over the previous
 * SPX_D - 1 = 6 layers. Key generation already builds that exact tree, so we
 * keep its 2^(h'+1)-1 nodes (16,368 bytes for h'=9, n=16) and reuse the auth
 * path during signing instead of rebuilding all 512 leaves every signature.
 *
 * The cached values are public tree nodes (WOTS public keys and hashes), and
 * the module holds one key per instance, so no per-key invalidation is needed.
 */

#define top_tree_cache_build SPX_NAMESPACE(top_tree_cache_build)
void top_tree_cache_build(unsigned char *root, const spx_ctx *ctx);

#define merkle_sign_top_cached SPX_NAMESPACE(merkle_sign_top_cached)
void merkle_sign_top_cached(uint8_t *sig, unsigned char *root,
                            const spx_ctx *ctx,
                            uint32_t wots_addr[8], uint32_t tree_addr[8],
                            uint32_t idx_leaf);

#endif
