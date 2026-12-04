/* SPDX-License-Identifier: AGPL-3.0-only */
/* Derived from TruffleHog v3.97.2, pkg/decoders/base64.go. */
#include "briar_decoders.h"

#include <stdlib.h>
#include <string.h>

static int fail(char **error)
{
    if (error) {
        const char message[] = "cannot decode Base64 chunk";
        *error = malloc(sizeof(message));
        if (*error) memcpy(*error, message, sizeof(message));
    }
    return -1;
}

enum { SEXTET_MASK = 127, STANDARD_ONLY = 128, URL_ONLY = 256, PADDING = 512 };

/* Store sextets plus one, leaving zero for bytes outside the union. The
 * high bits identify characters that constrain the choice of alphabet. */
static const uint16_t alphabet[256] = {
    ['A'] = 1, ['B'] = 2, ['C'] = 3, ['D'] = 4, ['E'] = 5, ['F'] = 6,
    ['G'] = 7, ['H'] = 8, ['I'] = 9, ['J'] = 10, ['K'] = 11, ['L'] = 12,
    ['M'] = 13, ['N'] = 14, ['O'] = 15, ['P'] = 16, ['Q'] = 17, ['R'] = 18,
    ['S'] = 19, ['T'] = 20, ['U'] = 21, ['V'] = 22, ['W'] = 23, ['X'] = 24,
    ['Y'] = 25, ['Z'] = 26,
    ['a'] = 27, ['b'] = 28, ['c'] = 29, ['d'] = 30, ['e'] = 31, ['f'] = 32,
    ['g'] = 33, ['h'] = 34, ['i'] = 35, ['j'] = 36, ['k'] = 37, ['l'] = 38,
    ['m'] = 39, ['n'] = 40, ['o'] = 41, ['p'] = 42, ['q'] = 43, ['r'] = 44,
    ['s'] = 45, ['t'] = 46, ['u'] = 47, ['v'] = 48, ['w'] = 49, ['x'] = 50,
    ['y'] = 51, ['z'] = 52,
    ['0'] = 53, ['1'] = 54, ['2'] = 55, ['3'] = 56, ['4'] = 57,
    ['5'] = 58, ['6'] = 59, ['7'] = 60, ['8'] = 61, ['9'] = 62,
    ['+'] = STANDARD_ONLY | 63, ['/'] = STANDARD_ONLY | 64,
    ['-'] = URL_ONLY | 63, ['_'] = URL_ONLY | 64, ['='] = PADDING
};

static bool end_char(unsigned char c)
{
    return c == '+' || c == '/' || c == '-' || c == '_' || c == '=';
}

/* Go uses non-Strict encodings, so unused final bits need not be zero. */
static int decode_ascii(br_slice input, br_bytes *out)
{
    *out = (br_bytes){0};
    if (input.len % 4 == 1) return 0;
    size_t meaningful = input.len;
    if (meaningful && input.data[meaningful - 1] == '=') --meaningful;
    if (meaningful && input.data[meaningful - 1] == '=') --meaningful;
    bool padded = meaningful != input.len;
    if (padded && input.len % 4) return 0;

    /* Shared characters decode identically in both alphabets. Seed the flags
     * with the alphabet required by padding or an incomplete quartet. */
    unsigned used = padded ? STANDARD_ONLY : input.len % 4 ? URL_ONLY : 0;
    size_t len = meaningful / 4 * 3 + meaningful % 4 * 6 / 8;
    if (!len) return 0;
    unsigned char *bytes = malloc(len);
    if (!bytes) return -1;
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t written = 0;
    for (size_t i = 0; i < meaningful; ++i) {
        unsigned entry = alphabet[input.data[i]];
        if (!entry || entry == PADDING) { free(bytes); return 0; }
        used |= entry;
        accumulator = (accumulator << 6) | ((entry & SEXTET_MASK) - 1);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            unsigned char byte = (unsigned char)(accumulator >> bits);
            if (byte > 127) { free(bytes); return 0; }
            bytes[written++] = byte;
        }
    }
    if ((used & (STANDARD_ONLY | URL_ONLY)) == (STANDARD_ONLY | URL_ONLY)) {
        free(bytes);
        return 0;
    }
    out->data = bytes;
    out->len = written;
    return 1;
}

static size_t find_bytes(br_slice input, br_slice needle)
{
    if (needle.len > input.len) return SIZE_MAX;
    for (size_t i = 0; i <= input.len - needle.len; ++i)
        if (input.data[i] == needle.data[0] &&
            !memcmp(input.data + i, needle.data, needle.len)) return i;
    return SIZE_MAX;
}

int br_base64_decode(br_slice input, br_bytes *decoded, bool *applied, char **error)
{
    if (error) *error = NULL;
    if (decoded) *decoded = (br_bytes){0};
    if (applied) *applied = false;
    if (!decoded || !applied || (!input.data && input.len)) return fail(error);
    br_bytes output = {0};
    size_t scan = 0, copied = 0, written = 0;
    bool found = false;
    while (scan < input.len) {
        while (scan < input.len && !alphabet[input.data[scan]]) ++scan;
        size_t begin = scan;
        while (scan < input.len && alphabet[input.data[scan]]) ++scan;
        size_t end = scan;
        /* Threshold is tested before trimming, and is strictly greater than 20. */
        if (end - begin <= 20) continue;
        while (begin < end && end_char(input.data[begin])) ++begin;
        size_t trimmed_end = end;
        while (trimmed_end > begin && end_char(input.data[trimmed_end - 1])) --trimmed_end;
        for (size_t i = begin; i < trimmed_end; ++i) {
            if (input.data[i] == '=') { begin = i + 1; break; }
        }
        br_slice encoded = {input.data + begin, end - begin};
        br_bytes value = {0};
        if (decode_ascii(encoded, &value) < 0) goto memory_error;
        if (!value.data) continue;
        if (!found) {
            output.data = malloc(input.len);
            if (!output.data) { free(value.data); goto memory_error; }
            found = true;
        }
        /* Upstream maps immutable candidate strings to decoded values. Repeating
         * that pure decode has the same result without a second dictionary.
         * Preserve bytes.Index semantics rather than assuming the run's offset. */
        br_slice remainder = {input.data + copied, input.len - copied};
        size_t offset = find_bytes(remainder, encoded);
        if (offset != SIZE_MAX) {
            memcpy(output.data + written, input.data + copied, offset);
            written += offset;
            memcpy(output.data + written, value.data, value.len);
            written += value.len;
            copied += offset + encoded.len;
        }
        free(value.data);
    }
    if (found) {
        memcpy(output.data + written, input.data + copied, input.len - copied);
        output.len = written + input.len - copied;
        *decoded = output;
        *applied = true;
    }
    return 0;
memory_error:
    free(output.data);
    return fail(error);
}
