/*
 * libFuzzer harness: incremental Node/Tree parser over a stream.
 * mpack_tree_init_stream with a read callback that hands out the input in small
 * chunks, parsing up to MAX_MESSAGES consecutive messages with either
 * mpack_tree_try_parse (non-blocking; a chunk of 0 means "no data yet") or
 * mpack_tree_parse (blocking), walking each parsed tree. Then the same data is
 * parsed once more with mpack_tree_init_pool on a small fixed node pool.
 * Input layout: byte 0 = mode (bit 0: try_parse, bit 1: small size/node limits),
 * bytes 1..4 = chunk-size pattern, rest = MessagePack data. All state lives in
 * a per-call stack struct.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "mpack/mpack.h"
#include "walk.h"

#define MAX_MESSAGES 8
#define MAX_POLLS 4096
#define POOL_NODES 64

typedef struct {
    const char* data;
    size_t left;
    uint8_t chunks[4];
    unsigned calls;
    int blocking;
} stream_t;

static size_t read_fn(mpack_tree_t* tree, char* buffer, size_t count) {
    stream_t* s = (stream_t*)mpack_tree_context(tree);
    size_t n = s->chunks[s->calls++ % 4];
    if (s->blocking && n == 0)
        n = 1; /* a blocking read returning 0 means EOF/error */
    if (n > count)
        n = count;
    if (n > s->left)
        n = s->left;
    memcpy(buffer, s->data, n);
    s->data += n;
    s->left -= n;
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 5)
        return -1;
    stream_t s;
    s.blocking = !(data[0] & 1);
    memcpy(s.chunks, data + 1, 4);
    for (int i = 0; i < 4; ++i)
        s.chunks[i] = (uint8_t)(s.chunks[i] % 64);
    s.data = (const char*)data + 5;
    s.left = size - 5;
    s.calls = 0;
    size_t max_size = (data[0] & 2) ? 256 : (1u << 20);
    size_t max_nodes = (data[0] & 2) ? 32 : (1u << 16);

    mpack_tree_t tree;
    mpack_tree_init_stream(&tree, read_fn, &s, max_size, max_nodes);
    int messages = 0, polls = 0;
    while (messages < MAX_MESSAGES && polls < MAX_POLLS && mpack_tree_error(&tree) == mpack_ok) {
        ++polls;
        if (s.blocking) {
            if (s.left == 0)
                break; /* nothing more to give: a blocking parse would only hit EOF */
            mpack_tree_parse(&tree);
            if (mpack_tree_error(&tree) != mpack_ok)
                break;
        } else if (!mpack_tree_try_parse(&tree)) {
            if (s.left == 0 && mpack_tree_error(&tree) == mpack_ok)
                break; /* incomplete trailing message */
            continue;
        }
        ++messages;
        mayhem_walk_tree(&tree);
    }
    mpack_tree_destroy(&tree);

    mpack_node_data_t pool[POOL_NODES];
    mpack_tree_init_pool(&tree, (const char*)data + 5, size - 5, pool, POOL_NODES);
    mpack_tree_parse(&tree);
    if (mpack_tree_error(&tree) == mpack_ok)
        mayhem_walk_tree(&tree);
    mpack_tree_destroy(&tree);
    return 0;
}
