/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline subset of TruffleHog PR #5682. */
#include "detectors.h"
#include "captures.h"
#include "findings.h"
#include <json-c/json.h>
#include <string.h>

static br_regex *pattern;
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
    if (!d || !out || (!input.data && input.len)) return fail(error, "invalid EUSend scan");
    if (verify) return fail(error, "EUSend live verification is not implemented");
    size_t original_len = out->len;
    br_captures keys = {0};
    int rc = br_captures_find(pattern, input, &keys, true, error);
    for (size_t i = 0; rc == 0 && i < keys.len; ++i) {
        const char *key = keys.items[i];
        br_result r = {0};
        br_json *mode = json_object_new_string_len(key + 3, 4);
        if (!mode || br_finding_key(&r, d->type, key, "key") ||
            !(r.extra_data = json_object_new_object()) || json_object_object_add(r.extra_data, "mode", mode)) {
            json_object_put(mode);
            rc = fail(error, "cannot create EUSend finding");
        } else if (br_results_push(out, &r)) rc = fail(error, "cannot append EUSend finding");
        br_result_clear(&r);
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
    br_slice payload = {r->raw.data, r->raw.len};
    if (payload.len >= 8 && (!memcmp(payload.data, "eu_live_", 8) || !memcmp(payload.data, "eu_test_", 8))) {
        payload.data += 8;
        payload.len -= 8;
    }
    return br_known_false_positive(payload, terms, sizeof(terms) / sizeof(terms[0]), false, reason);
}

static const char *const keywords[] = {"eu_live_", "eu_test_"};
static br_detector detector = {
    .type = 1085, .name = "EUSend", .custom_name = "",
    .description = "EUSend email API keys (offline detection only).",
    .keywords = keywords, .nkeywords = 2,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .false_positive = false_positive, .scan = scan,
};

int br_eusend_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid EUSend detector output");
    *out = NULL;
    /* Match the complete unpadded base64url encoding and capture only the key. */
    if (!pattern && br_regex_compile("\\b(eu_(?:live|test)_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])(?:[^A-Za-z0-9_-]|$)", &pattern, error)) return -1;
    detector.state = pattern;
    *out = &detector;
    return 0;
}
