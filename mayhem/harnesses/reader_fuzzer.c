/*
 * libFuzzer harness: Reader API, mpack_discard() over arbitrary data.
 * (a) in-memory reader: peek the next tag and discard whole elements until the
 *     data is consumed or an error is flagged;
 * (b) the same through a streaming reader with a small buffer and a fill
 *     callback that hands out the data in small chunks (straddle/refill paths).
 * Nesting depth is deliberately NOT limited: mpack_discard must handle any depth.
 * Input: byte 0 selects the chunk size for (b), the rest is MessagePack data.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "mpack/mpack.h"

typedef struct {
    const char* data;
    size_t left;
    size_t chunk;
} source_t;

static size_t fill(mpack_reader_t* reader, char* buffer, size_t count) {
    source_t* src = (source_t*)mpack_reader_context(reader);
    size_t n = count < src->chunk ? count : src->chunk;
    if (n > src->left)
        n = src->left;
    memcpy(buffer, src->data, n);
    src->data += n;
    src->left -= n;
    return n;
}

static void discard_all(mpack_reader_t* reader) {
    /* each successful discard consumes at least one byte, so this terminates */
    while (mpack_reader_error(reader) == mpack_ok && mpack_reader_remaining(reader, NULL) > 0) {
        (void)mpack_peek_tag(reader);
        mpack_discard(reader);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return -1;
    size_t chunk = (size_t)(data[0] % 41) + 1;
    const char* msg = (const char*)data + 1;
    size_t len = size - 1;

    mpack_reader_t reader;
    mpack_reader_init_data(&reader, msg, len);
    discard_all(&reader);
    mpack_reader_destroy(&reader);

    char buffer[MPACK_READER_MINIMUM_BUFFER_SIZE + 1];
    source_t src = {msg, len, chunk};
    mpack_reader_init(&reader, buffer, sizeof(buffer), 0);
    mpack_reader_set_context(&reader, &src);
    mpack_reader_set_fill(&reader, fill);
    while (mpack_reader_error(&reader) == mpack_ok &&
           (src.left > 0 || mpack_reader_remaining(&reader, NULL) > 0)) {
        mpack_discard(&reader);
    }
    mpack_reader_destroy(&reader);
    return 0;
}
