/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline detection from TruffleHog PR #5555. */
#include "detectors.h"
#include "key_scan.h"

#include <string.h>

static int scan(const br_detector *detector, const br_scan_ctx *ctx, bool verify,
                br_slice input, br_results *out, char **error)
{
    if (verify) {
        if (error) *error = strdup("GitBook live verification is not implemented");
        return -1;
    }
    return br_scan_unique_key(detector, ctx, false, input, out, "key", NULL, error);
}

static bool false_positive(const br_detector *detector, const br_result *result, char **reason)
{
    (void)detector;
    static const char *const terms[] = {"example", "xxxxxx", "aaaaaa", "abcde", "00000", "sample", "*****"};
    return br_known_false_positive((br_slice){result->raw.data, result->raw.len},
                                   terms, sizeof(terms) / sizeof(terms[0]), false, reason);
}

static const char *const keywords[] = {"gb_api_"};
static br_regex *regex;
static br_detector detector = {
    .type = 1080, .version = 0, .name = "GitBook", .custom_name = "",
    .description = "GitBook is a documentation platform. Personal API tokens give access to a user's GitBook content and organizations.",
    .keywords = keywords, .nkeywords = 1,
    .max_secret_size = -1, .start_offset = -1, .max_credential_span = -1,
    .false_positive = false_positive, .scan = scan,
};

int br_gitbook_init(const br_detector **out, char **error)
{
    if (error) *error = NULL;
    if (!out) {
        if (error) *error = strdup("invalid GitBook detector output");
        return -1;
    }
    *out = NULL;
    if (!regex && br_regex_compile("\\b(gb_api_[A-Za-z0-9]{40})\\b", &regex, error) != 0)
        return -1;
    detector.state = regex;
    *out = &detector;
    return 0;
}
