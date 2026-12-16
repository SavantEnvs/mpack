/*
 * libFuzzer harness: typed Expect API (mpack-expect.c) over arbitrary data.
 * Input layout: byte 0 = number of opcode bytes N (mod 64), then N opcode bytes,
 * then the MessagePack data. The opcodes are applied in order (cycling) to an
 * in-memory reader, each calling one mpack_expect_* function, until the reader
 * flags an error, the data is consumed, or MAX_STEPS calls were made.
 * Compound values (array/map) are entered with *_max, their children discarded,
 * and closed with mpack_done_*, so the API is always used as documented.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "mpack/mpack.h"

#define MAX_STEPS 512

static const char* strings[] = {"", "a", "type", "id", "name", "value", "data"};
#define NSTRINGS (sizeof(strings) / sizeof(*strings))

static void step(mpack_reader_t* r, uint8_t op) {
    char buf[48];
    size_t size;
    switch (op % 40) {
    case 0: (void)mpack_expect_u8(r); break;
    case 1: (void)mpack_expect_u16(r); break;
    case 2: (void)mpack_expect_u32(r); break;
    case 3: (void)mpack_expect_u64(r); break;
    case 4: (void)mpack_expect_i8(r); break;
    case 5: (void)mpack_expect_i16(r); break;
    case 6: (void)mpack_expect_i32(r); break;
    case 7: (void)mpack_expect_i64(r); break;
    case 8: (void)mpack_expect_float(r); break;
    case 9: (void)mpack_expect_double(r); break;
    case 10: (void)mpack_expect_float_strict(r); break;
    case 11: (void)mpack_expect_double_strict(r); break;
    case 12: mpack_expect_nil(r); break;
    case 13: (void)mpack_expect_bool(r); break;
    case 14: (void)mpack_expect_uint_range(r, 3, 1000); break;
    case 15: (void)mpack_expect_int_range(r, -100, 100); break;
    case 16: mpack_expect_cstr(r, buf, sizeof(buf)); break;
    case 17: mpack_expect_utf8_cstr(r, buf, sizeof(buf)); break;
    case 18: { char* s = mpack_expect_cstr_alloc(r, 1 << 16); if (s) MPACK_FREE(s); break; }
    case 19: { char* s = mpack_expect_utf8_cstr_alloc(r, 1 << 16); if (s) MPACK_FREE(s); break; }
    case 20: (void)mpack_expect_str_buf(r, buf, sizeof(buf)); break;
    case 21: (void)mpack_expect_utf8(r, buf, sizeof(buf)); break;
    case 22: (void)mpack_expect_bin_buf(r, buf, sizeof(buf)); break;
    case 23: { char* d = mpack_expect_bin_alloc(r, 1 << 16, &size); if (d) MPACK_FREE(d); break; }
#if MPACK_EXTENSIONS
    case 24: { int8_t t; (void)mpack_expect_ext_buf(r, &t, buf, sizeof(buf)); break; }
    case 25: { int8_t t; char* d = mpack_expect_ext_alloc(r, &t, 1 << 16, &size); if (d) MPACK_FREE(d); break; }
    case 26: (void)mpack_expect_timestamp(r); break;
#endif
    case 27: (void)mpack_expect_enum(r, strings, NSTRINGS); break;
    case 28: (void)mpack_expect_enum_optional(r, strings, NSTRINGS); break;
    case 29: { bool found[NSTRINGS] = {false}; (void)mpack_expect_key_cstr(r, strings, found, NSTRINGS); break; }
    case 30: { bool found[16] = {false}; (void)mpack_expect_key_uint(r, found, 16); break; }
    case 31: {
        uint32_t n = mpack_expect_array_max(r, 64);
        for (uint32_t i = 0; i < n && mpack_reader_error(r) == mpack_ok; ++i)
            mpack_discard(r);
        mpack_done_array(r);
        break;
    }
    case 32: {
        uint32_t n = mpack_expect_map_max(r, 64);
        for (uint32_t i = 0; i < n && mpack_reader_error(r) == mpack_ok; ++i) {
            mpack_discard(r);
            mpack_discard(r);
        }
        mpack_done_map(r);
        break;
    }
    case 33: {
        uint32_t n;
        if (mpack_expect_array_max_or_nil(r, 64, &n)) {
            for (uint32_t i = 0; i < n && mpack_reader_error(r) == mpack_ok; ++i)
                mpack_discard(r);
            mpack_done_array(r);
        }
        break;
    }
    case 34: {
        uint32_t n = mpack_expect_str(r);
        if (mpack_reader_error(r) != mpack_ok)
            break;
        if (n <= (1u << 16)) {
            char* p = mpack_read_bytes_alloc(r, n);
            if (p) MPACK_FREE(p);
        } else {
            mpack_skip_bytes(r, n);
        }
        mpack_done_str(r);
        break;
    }
    case 38: {
        uint32_t n = mpack_expect_bin(r);
        if (mpack_reader_error(r) != mpack_ok)
            break;
        if (n <= sizeof(buf) && mpack_should_read_bytes_inplace(r, n))
            (void)mpack_read_bytes_inplace(r, n);
        else
            mpack_skip_bytes(r, n);
        mpack_done_bin(r);
        break;
    }
    case 35: mpack_expect_str_match(r, "type", 4); break;
    case 36: mpack_expect_cstr_match(r, "id"); break;
    case 37: (void)mpack_expect_double_range(r, -1.0, 1.0); break;
    default: mpack_discard(r); break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return -1;
    size_t nops = data[0] % 64;
    if (nops == 0 || size < 1 + nops)
        return -1;
    const uint8_t* ops = data + 1;
    const char* msg = (const char*)data + 1 + nops;
    size_t len = size - 1 - nops;

    mpack_reader_t reader;
    mpack_reader_init_data(&reader, msg, len);
    for (size_t i = 0; i < MAX_STEPS; ++i) {
        if (mpack_reader_error(&reader) != mpack_ok || mpack_reader_remaining(&reader, NULL) == 0)
            break;
        step(&reader, ops[i % nops]);
    }
    mpack_reader_destroy(&reader);
    return 0;
}
