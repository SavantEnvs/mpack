/*
 * libFuzzer harness: Node/Tree API over an in-memory buffer.
 * mpack_tree_init_data -> mpack_tree_parse (repeated for each message in the
 * buffer) -> walk every node with the typed mpack_node_* accessors.
 */
#include <stddef.h>
#include <stdint.h>
#include "mpack/mpack.h"
#include "walk.h"

#define MAX_MESSAGES 8

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    mpack_tree_t tree;
    mpack_tree_init_data(&tree, (const char*)data, size);
    for (int i = 0; i < MAX_MESSAGES; ++i) {
        mpack_tree_parse(&tree);
        if (mpack_tree_error(&tree) != mpack_ok)
            break;
        (void)mpack_tree_size(&tree);
        mayhem_walk_tree(&tree);
        if (mpack_tree_error(&tree) != mpack_ok)
            break;
    }
    mpack_tree_destroy(&tree);
    return 0;
}
