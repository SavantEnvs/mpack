/*
 * libFuzzer harness: Reader -> Writer -> Tree round trip, in memory.
 * An in-memory port of upstream's test/fuzz/fuzz.c (AFL, stdin): decode the
 * input element by element with the Reader tag API, re-encode every element
 * into a growable Writer, then parse the written buffer with the Node API and
 * print it with the pseudo-JSON printer. Keeps fuzz.c's depth limit of 1024
 * on its own recursion (the printers recurse too).
 */
#include <stddef.h>
#include <stdint.h>
#include "mpack/mpack.h"

static void print_callback(void* context, const char* data, size_t count) {
    size_t* total = (size_t*)context;
    *total += count;
    (void)data;
}

static void transfer_bytes(mpack_reader_t* reader, mpack_writer_t* writer, uint32_t count) {
    if (mpack_should_read_bytes_inplace(reader, count)) {
        const char* data = mpack_read_bytes_inplace(reader, count);
        if (mpack_reader_error(reader) == mpack_ok)
            mpack_write_bytes(writer, data, count);
        return;
    }
    while (count > 0) {
        char buffer[79];
        uint32_t step = (count < sizeof(buffer)) ? count : (uint32_t)sizeof(buffer);
        mpack_read_bytes(reader, buffer, step);
        if (mpack_reader_error(reader) != mpack_ok)
            return;
        mpack_write_bytes(writer, buffer, step);
        count -= step;
    }
}

static void transfer_element(mpack_reader_t* reader, mpack_writer_t* writer, int depth) {
    if (depth >= 1024) {
        mpack_reader_flag_error(reader, mpack_error_too_big);
        return;
    }
    ++depth;
    mpack_tag_t tag = mpack_read_tag(reader);
    if (mpack_reader_error(reader) != mpack_ok)
        return;
    mpack_write_tag(writer, tag);
    switch (tag.type) {
#if MPACK_EXTENSIONS
    case mpack_type_ext:
#endif
    case mpack_type_str:
    case mpack_type_bin:
        transfer_bytes(reader, writer, mpack_tag_bytes(&tag));
        if (mpack_reader_error(reader) != mpack_ok)
            return;
        mpack_done_type(reader, tag.type);
        mpack_finish_type(writer, tag.type);
        break;
    case mpack_type_map:
        for (uint32_t i = 0; i < mpack_tag_map_count(&tag); ++i) {
            transfer_element(reader, writer, depth);
            if (mpack_reader_error(reader) != mpack_ok)
                return;
            transfer_element(reader, writer, depth);
            if (mpack_reader_error(reader) != mpack_ok)
                return;
        }
        mpack_done_map(reader);
        mpack_finish_map(writer);
        break;
    case mpack_type_array:
        for (uint32_t i = 0; i < mpack_tag_array_count(&tag); ++i) {
            transfer_element(reader, writer, depth);
            if (mpack_reader_error(reader) != mpack_ok)
                return;
        }
        mpack_done_array(reader);
        mpack_finish_array(writer);
        break;
    default:
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* input, size_t size) {
    char* data = NULL;
    size_t len = 0;
    mpack_writer_t writer;
    mpack_writer_init_growable(&writer, &data, &len);

    mpack_reader_t reader;
    mpack_reader_init_data(&reader, (const char*)input, size);
    transfer_element(&reader, &writer, 0);

    mpack_error_t rerr = mpack_reader_destroy(&reader);
    if (rerr != mpack_ok) {
        /* the writer holds an incomplete element; cancel it before destroying */
        mpack_writer_flag_error(&writer, rerr);
    }
    mpack_error_t werr = mpack_writer_destroy(&writer);
    if (rerr == mpack_ok && werr == mpack_ok && data) {
        mpack_tree_t tree;
        mpack_tree_init_data(&tree, data, len);
        mpack_tree_parse(&tree);
        if (mpack_tree_error(&tree) == mpack_ok) {
            size_t total = 0;
            mpack_node_print_to_callback(mpack_tree_root(&tree), print_callback, &total);
        }
        mpack_tree_destroy(&tree);
        mpack_print_data_to_callback(data, len, print_callback, &(size_t){0});
    }
    if (data)
        MPACK_FREE(data);
    return 0;
}
