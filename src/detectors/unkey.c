/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline detector from TruffleHog PR #5564. */
#include "detectors.h"
#include "captures.h"
#include "findings.h"
#include <json-c/json.h>
#include <string.h>

static br_regex *pattern;
static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/* Only called for exact-length regex captures. The signed portion includes
 * both literal markers; six Base58 digits include any leading zeroes. */
static bool valid_checksum(const char *key)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < 57; ++i) {
        crc ^= (unsigned char)key[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1) ? UINT32_C(0x82f63b78) : 0);
    }
    crc = ~crc;
    for (size_t i = 63; i > 57; --i) {
        if (key[i - 1] != alphabet[crc % 58]) return false;
        crc /= 58;
    }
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
    if (!d || !d->state || !out || (!input.data && input.len)) return fail(error, "invalid Unkey scan");
    if (verify) return fail(error, "Unkey live verification is not implemented");
    size_t original = out->len;
    br_captures keys = {0};
    int rc = br_captures_find(pattern, input, &keys, true, error);
    for (size_t i = 0; !rc && i < keys.len; ++i) {
        if (!valid_checksum(keys.items[i])) continue;
        br_result r = {0};
        if (br_finding_key(&r, d->type, keys.items[i], "key") ||
            !(r.extra_data = json_object_new_object())) rc = -1;
        if (!rc) {
            br_json *url = json_object_new_string("https://www.unkey.com/docs/security/root-keys");
            if (!url || json_object_object_add(r.extra_data, "rotation_guide", url)) {
                json_object_put(url);
                rc = -1;
            }
        }
        if (!rc) rc = br_results_push(out, &r);
        br_result_clear(&r);
        if (rc) rc = fail(error, "cannot append Unkey finding");
    }
    br_captures_clear(&keys);
    if (rc) while (out->len > original) br_result_clear(&out->items[--out->len]);
    return rc;
}

/* Every emitted result has passed both format and checksum checks. The global
 * wordlist would reject the literal key_ in the required prefix. */
static bool false_positive(const br_detector *d, const br_result *r, char **reason)
{
    (void)d; (void)r;
    if (reason) *reason = NULL;
    return false;
}

static const char *const keywords[] = {"unkeyv1"};
static br_detector detector = {
    .type = 1082, .name = "Unkey", .custom_name = "",
    .description = "Unkey workspace root keys (offline checksum validation only).",
    .keywords = keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .scan = scan, .false_positive = false_positive,
};

int br_unkey_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid Unkey detector output");
    *out = NULL;
    if (!pattern && br_regex_compile("\\b(unkey_[1-9A-HJ-NP-Za-km-z]{8}unkeyv1[1-9A-HJ-NP-Za-km-z]{42})\\b", &pattern, error)) return -1;
    detector.state = pattern;
    *out = &detector;
    return 0;
}
