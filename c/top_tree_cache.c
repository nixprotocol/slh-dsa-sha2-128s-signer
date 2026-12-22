#include <stdint.h>
#include <string.h>

#include "top_tree_cache.h"
#include "address.h"
#include "merkle.h"
#include "params.h"
#include "thash.h"
#include "wots.h"
#include "wotsx1.h"

#if SPX_TREE_HEIGHT > 12
#error "top_tree_cache is only intended for small top-layer trees (128s has h'=9)"
#endif

#define TOP_TREE_LEAVES ((uint32_t)1 << SPX_TREE_HEIGHT)
#define TOP_TREE_NODES ((((size_t)1 << (SPX_TREE_HEIGHT + 1))) - 1)

static unsigned char g_top_tree[TOP_TREE_NODES * SPX_N];
static int g_top_ready;

/* Node offset of level l: sum_{i=0}^{l-1} 2^(h-i), level 0 = leaves. */
static size_t level_offset(uint32_t level)
{
    return (((size_t)1 << (SPX_TREE_HEIGHT + 1)) -
            ((size_t)1 << (SPX_TREE_HEIGHT + 1 - level)));
}

void top_tree_cache_build(unsigned char *root, const spx_ctx *ctx)
{
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};
    unsigned steps[SPX_WOTS_LEN] = {0};
    struct leaf_info_x1 info = {0};
    uint32_t i;
    uint32_t h;

    /* Leaves: WOTS public key per leaf at layer SPX_D - 1, tree address 0. */
    set_layer_addr(wots_addr, SPX_D - 1);
    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    info.wots_steps = steps;
    info.wots_sign_leaf = (uint32_t)~0; /* public-key generation only */
    copy_subtree_addr(&info.leaf_addr[0], wots_addr);
    copy_subtree_addr(&info.pk_addr[0], wots_addr);
    set_type(&info.pk_addr[0], SPX_ADDR_TYPE_WOTSPK);

    for (i = 0; i < TOP_TREE_LEAVES; i++) {
        wots_gen_leafx1(g_top_tree + (size_t)i * SPX_N, ctx, i, &info);
    }

    /* Internal nodes, level by level (same addresses as treehashx1). */
    set_layer_addr(tree_addr, SPX_D - 1);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    for (h = 1; h <= SPX_TREE_HEIGHT; h++) {
        size_t prev = level_offset(h - 1);
        size_t cur = level_offset(h);
        uint32_t count = (uint32_t)1 << (SPX_TREE_HEIGHT - h);
        for (i = 0; i < count; i++) {
            set_tree_height(tree_addr, h);
            set_tree_index(tree_addr, i);
            thash(g_top_tree + (cur + i) * SPX_N,
                  g_top_tree + (prev + 2 * (size_t)i) * SPX_N,
                  2, ctx, tree_addr);
        }
    }

    g_top_ready = 1;
    memcpy(root, g_top_tree + level_offset(SPX_TREE_HEIGHT) * SPX_N, SPX_N);
}

void merkle_sign_top_cached(uint8_t *sig, unsigned char *root,
                            const spx_ctx *ctx,
                            uint32_t wots_addr[8], uint32_t tree_addr[8],
                            uint32_t idx_leaf)
{
    unsigned char *auth_path = sig + SPX_WOTS_BYTES;
    struct leaf_info_x1 info = {0};
    unsigned steps[SPX_WOTS_LEN] = {0};
    unsigned char leaf[SPX_N];
    uint32_t h;

    if (!g_top_ready || idx_leaf >= TOP_TREE_LEAVES) {
        merkle_sign(sig, root, ctx, wots_addr, tree_addr, idx_leaf);
        return;
    }

    chain_lengths(steps, root);
    info.wots_sig = sig;
    info.wots_steps = steps;
    info.wots_sign_leaf = idx_leaf;
    set_type(&tree_addr[0], SPX_ADDR_TYPE_HASHTREE);
    set_type(&info.pk_addr[0], SPX_ADDR_TYPE_WOTSPK);
    copy_subtree_addr(&info.leaf_addr[0], wots_addr);
    copy_subtree_addr(&info.pk_addr[0], wots_addr);

    /* Emits the WOTS signature for idx_leaf and recomputes its leaf. */
    wots_gen_leafx1(leaf, ctx, idx_leaf, &info);

    if (memcmp(leaf, g_top_tree + (size_t)idx_leaf * SPX_N, SPX_N) != 0) {
        /* Should be impossible for a cache built from the same key; recompute
           the whole tree so a corrupt cache cannot yield an invalid signature. */
        merkle_sign(sig, root, ctx, wots_addr, tree_addr, idx_leaf);
        return;
    }

    for (h = 0; h < SPX_TREE_HEIGHT; h++) {
        size_t sibling = ((size_t)(idx_leaf >> h) ^ 1);
        memcpy(auth_path + (size_t)h * SPX_N,
               g_top_tree + level_offset(h) * SPX_N + sibling * SPX_N, SPX_N);
    }
    memcpy(root, g_top_tree + level_offset(SPX_TREE_HEIGHT) * SPX_N, SPX_N);
}
