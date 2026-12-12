/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline subset of TruffleHog PR #5640. */
#include "detectors.h"
#include "captures.h"
#include "findings.h"

#include <string.h>

static br_regex *pattern;

/* The regex bounds the key. The issuer checksums the prefix and payload,
 * excluding the final underscore, with IEEE CRC32 in six base62 digits. */
static bool checksum_valid(const char *key)
{
    static const char digits[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < 57; ++i) {
        crc ^= (unsigned char)key[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1) ? UINT32_C(0xedb88320) : 0);
    }
    crc = ~crc;
    for (size_t i = 64; i > 58; crc /= 62)
        if (key[--i] != digits[crc % 62]) return false;
    return true;
}

static int fail(char **error, const char *message)
{
    if (error) *error = strdup(message);
    return -1;
}

static int scan(const br_detector *d, const br_scan_ctx *ctx, bool verify,
                br_slice input, br_results *out, char **error)
{
    (void)ctx;
    if (error) *error = NULL;
    if (!d || !out || (!input.data && input.len)) return fail(error, "invalid Loops scan");
    if (verify) return fail(error, "Loops live verification is not implemented");
    size_t original_len = out->len;
    br_captures keys = {0};
    int rc = br_captures_find(pattern, input, &keys, true, error);
    for (size_t i = 0; rc == 0 && i < keys.len; ++i) {
        if (!checksum_valid(keys.items[i])) continue;
        br_result result = {0};
        if (br_finding_key(&result, d->type, keys.items[i], "key") || br_results_push(out, &result))
            rc = fail(error, "cannot append Loops finding");
        br_result_clear(&result);
    }
    if (rc != 0)
        while (out->len > original_len) br_result_clear(&out->items[--out->len]);
    br_captures_clear(&keys);
    return rc;
}

static bool false_positive(const br_detector *d, const br_result *r, char **reason)
{
    (void)d;
    static const char *const terms[] = {"example", "xxxxxx", "aaaaaa", "abcde", "00000", "sample", "*****"};
    return br_known_false_positive((br_slice){r->raw.data, r->raw.len}, terms,
                                   sizeof(terms) / sizeof(terms[0]), false, reason);
}

static const char *const keywords[] = {"loops_ak_"};
static br_detector detector = {
    .type = 1081, .name = "Loops", .custom_name = "",
    .description = "Loops API keys (offline checksum validation only).",
    .keywords = keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .false_positive = false_positive, .scan = scan,
};

int br_loops_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid Loops detector output");
    *out = NULL;
    if (!pattern && br_regex_compile("\\b(loops_ak_[0-9A-Za-z]{48}_[0-9A-Za-z]{6})\\b", &pattern, error))
        return -1;
    detector.state = pattern;
    *out = &detector;
    return 0;
}
