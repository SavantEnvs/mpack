/*
 * Shared node-tree walker for the mpack tree harnesses (mayhem/harnesses).
 * Calls the typed mpack_node_* accessors for every node of a parsed tree.
 * The walker's own recursion is capped (MAYHEM_WALK_DEPTH) so the harness
 * cannot overflow its own stack; the library's parser itself is iterative.
 */
#ifndef MAYHEM_MPACK_WALK_H
#define MAYHEM_MPACK_WALK_H

#include "mpack/mpack.h"

#define MAYHEM_WALK_DEPTH 512

static const char* mayhem_enum_strings[] = {"", "a", "type", "id", "name", "value", "data"};

/* checked != 0 also calls the accessors that flag a tree error on bad data
 * (invalid UTF-8, embedded NUL, duplicate keys); after the first such error
 * every node reads as nil, so the walk runs once without them first. */
static void mayhem_walk(mpack_node_t node, int depth, int checked) {
    if (depth >= MAYHEM_WALK_DEPTH || mpack_node_error(node) != mpack_ok)
        return;
    switch (mpack_node_type(node)) {
    case mpack_type_nil:
        (void)mpack_node_is_nil(node);
        break;
    case mpack_type_bool:
        (void)mpack_node_bool(node);
        break;
    case mpack_type_int:
    case mpack_type_uint:
        if (mpack_node_type(node) == mpack_type_int)
            (void)mpack_node_i64(node);
        else
            (void)mpack_node_u64(node);
        (void)mpack_node_double(node);
        break;
    case mpack_type_float:
    case mpack_type_double:
        (void)mpack_node_float(node);
        (void)mpack_node_double(node);
        (void)mpack_node_double_strict(node);
        break;
    case mpack_type_str: {
        char buf[64];
        (void)mpack_node_strlen(node);
        (void)mpack_node_str(node);
        (void)mpack_node_enum_optional(node, mayhem_enum_strings,
                sizeof(mayhem_enum_strings) / sizeof(*mayhem_enum_strings));
        if (!checked)
            break;
        mpack_node_check_utf8(node);
        mpack_node_copy_utf8_cstr(node, buf, sizeof(buf));
        char* s = mpack_node_cstr_alloc(node, 4096);
        if (s) MPACK_FREE(s);
        s = mpack_node_utf8_cstr_alloc(node, 4096);
        if (s) MPACK_FREE(s);
        break;
    }
    case mpack_type_bin: {
        char buf[64];
        (void)mpack_node_bin_data(node);
        (void)mpack_node_bin_size(node);
        (void)mpack_node_copy_data(node, buf, sizeof(buf));
        char* d = mpack_node_data_alloc(node, 4096);
        if (d) MPACK_FREE(d);
        break;
    }
#if MPACK_EXTENSIONS
    case mpack_type_ext:
        (void)mpack_node_exttype(node);
        (void)mpack_node_data(node);
        (void)mpack_node_data_len(node);
        break;
#endif
    case mpack_type_array: {
        size_t n = mpack_node_array_length(node);
        for (size_t i = 0; i < n; ++i)
            mayhem_walk(mpack_node_array_at(node, i), depth + 1, checked);
        break;
    }
    case mpack_type_map: {
        size_t n = mpack_node_map_count(node);
        for (size_t i = 0; i < n; ++i) {
            mayhem_walk(mpack_node_map_key_at(node, i), depth + 1, checked);
            mayhem_walk(mpack_node_map_value_at(node, i), depth + 1, checked);
        }
        if (!checked)
            break;
        /* key lookups: these flag a tree error on duplicate keys, so do them last */
        (void)mpack_node_map_contains_cstr(node, "id");
        (void)mpack_node_map_cstr_optional(node, "type");
        (void)mpack_node_map_int_optional(node, 1);
        (void)mpack_node_map_uint_optional(node, 0);
        break;
    }
    default:
        break;
    }
}

static void mayhem_walk_tree(mpack_tree_t* tree) {
    mayhem_walk(mpack_tree_root(tree), 0, 0);
    mayhem_walk(mpack_tree_root(tree), 0, 1);
}

#endif
