/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline extraction from TruffleHog PR #5484. */
#include "detectors.h"
#include "captures.h"
#include "findings.h"
#include "key_scan.h"

#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>

static int fail(char **error, const char *message)
{
    if (error) *error = strdup(message);
    return -1;
}

static int add_string(br_json *object, const char *name, const char *value)
{
    br_json *entry = json_object_new_string(value);
    if (!entry) return -1;
    if (json_object_object_add(object, name, entry) == 0) return 0;
    json_object_put(entry);
    return -1;
}

static int scan(const br_detector *detector, const br_scan_ctx *ctx, bool verify,
                br_slice input, br_results *out, char **error)
{
    (void)ctx;
    if (error) *error = NULL;
    if (!detector || !detector->state || !out || (!input.data && input.len))
        return fail(error, "invalid Baseten scan");
    size_t original_len = out->len;
    br_captures keys = {0};
    int rc = br_captures_find(detector->state, input, &keys, true, error);
    for (size_t i = 0; rc == 0 && i < keys.len; ++i) {
        br_result result = {0};
        br_slice key = br_captures_at(&keys, i);
        if (br_finding_key_bytes(&result, detector->type, key, "key") != 0)
            rc = fail(error, "cannot create Baseten result");
        if (rc == 0) {
            result.extra_data = json_object_new_object();
            if (!result.extra_data ||
                add_string(result.extra_data, "version", detector->version == 1 ? "1" : "2") ||
                add_string(result.extra_data, "rotation_guide",
                           "https://docs.baseten.co/reference/management-api/api-keys/delete-an-api-key"))
                rc = fail(error, "cannot create Baseten metadata");
        }
        if (rc == 0 && verify &&
            br_result_set_verification_error(&result, "Baseten verification is not implemented", &key, 1))
            rc = fail(error, "cannot store Baseten verification error");
        if (rc == 0 && br_results_push(out, &result) != 0)
            rc = fail(error, "cannot append Baseten result");
        br_result_clear(&result);
    }
    if (rc != 0)
        while (out->len > original_len) br_result_clear(&out->items[--out->len]);
    br_captures_clear(&keys);
    return rc;
}

static const char *const v1_keywords[] = {"baseten"};
static const char *const v2_keywords[] = {"b10_"};
static br_detector v1 = {
    .type = 1079, .version = 1, .name = "Baseten", .custom_name = "",
    .description = "Legacy Baseten API keys (offline detection only).",
    .keywords = v1_keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .scan = scan,
};
static br_detector v2 = {
    .type = 1079, .version = 2, .name = "Baseten", .custom_name = "",
    .description = "Baseten API keys with a b10_ prefix (offline detection only).",
    .keywords = v2_keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .scan = scan,
};

int br_baseten_v1_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid Baseten v1 detector output");
    *out = NULL;
    if (br_key_pattern_init(&v1, "\\b([A-Za-z0-9]{8}\\.[A-Za-z0-9]{32})\\b", error))
        return -1;
    *out = &v1;
    return 0;
}

int br_baseten_v2_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid Baseten v2 detector output");
    *out = NULL;
    if (!v2.state) {
        br_regex *pattern = NULL;
        if (br_regex_compile("\\b(b10_[A-Za-z0-9]{8}\\.[A-Za-z0-9]{32})\\b", &pattern, error))
            return -1;
        v2.state = pattern;
    }
    *out = &v2;
    return 0;
}
