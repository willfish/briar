/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline detection from TruffleHog PR #5322. */
#include "detectors.h"
#include "captures.h"
#include "findings.h"

#include <json-c/json.h>
#include <string.h>

static int fail(char **error, const char *message)
{
    if (error) *error = strdup(message);
    return -1;
}

static bool key_byte(unsigned char byte)
{
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
           (byte >= '0' && byte <= '9') || byte == '_' || byte == '-';
}

typedef struct {
    br_slice input;
    br_captures keys;
} matches;

static int capture(void *user, const br_span *groups, size_t ngroups)
{
    matches *found = user;
    if (ngroups != 2) return -1;
    size_t end = groups[1].end;
    /* Leave the delimiter for the next match, including single separators. */
    if (end < found->input.len && key_byte(found->input.data[end])) return 0;
    return br_captures_push(&found->keys,
                            (br_slice){found->input.data + groups[1].begin, end - groups[1].begin},
                            true, NULL);
}

static int add_string(br_json *object, const char *name, const char *value)
{
    br_json *string = json_object_new_string(value);
    if (!string) return -1;
    if (json_object_object_add(object, name, string) == 0) return 0;
    json_object_put(string);
    return -1;
}

static int append(const br_detector *detector, br_results *out, br_slice key, char **error)
{
    br_result result = {0};
    if (br_finding_key_bytes(&result, detector->type, key, "key") != 0)
        return fail(error, "cannot create Composio finding");
    result.extra_data = json_object_new_object();
    const char *kind = key.data[0] == 'a' ? "project" : key.data[0] == 'o' ? "org" : "user";
    if (!result.extra_data || add_string(result.extra_data, "key_type", kind) != 0 ||
        add_string(result.extra_data, "rotation_guide",
                   "https://docs.composio.dev/reference/api-reference/api-keys/postApiKeyRevocation") != 0 ||
        br_results_push(out, &result) != 0) {
        br_result_clear(&result);
        return fail(error, "cannot append Composio finding");
    }
    return 0;
}

static int scan(const br_detector *detector, const br_scan_ctx *ctx, bool verify,
                br_slice input, br_results *out, char **error)
{
    (void)ctx;
    if (error) *error = NULL;
    if (!detector || !detector->state || !out || (!input.data && input.len))
        return fail(error, "invalid Composio scan");
    if (verify) return fail(error, "Composio live verification is not implemented");
    size_t original_len = out->len;
    matches found = {.input = input};
    int rc = br_regex_each(detector->state, input, capture, &found, error);
    for (size_t i = 0; !rc && i < found.keys.len; ++i)
        rc = append(detector, out, br_captures_at(&found.keys, i), error);
    if (rc != 0)
        while (out->len > original_len) br_result_clear(&out->items[--out->len]);
    br_captures_clear(&found.keys);
    return rc;
}

static const char *const keywords[] = {"ak_"};
static br_regex *regex;
static br_detector detector = {
    .type = 1077, .version = 0, .name = "Composio", .custom_name = "",
    .description = "Composio is an integration platform for AI agents. Composio API keys authenticate calls that execute tools, read connected accounts and manage triggers for a project, an organization or a user.",
    .keywords = keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .scan = scan,
};

int br_composio_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) return fail(error, "invalid Composio detector output");
    *out = NULL;
    if (!regex && br_regex_compile(
            "(?:^|[^A-Za-z0-9_-])((?:o?ak_[A-Za-z0-9_-]{20}|uak_[A-Za-z0-9_-]{43}))",
            &regex, error) != 0)
        return -1;
    detector.state = regex;
    *out = &detector;
    return 0;
}
