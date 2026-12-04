/* SPDX-License-Identifier: AGPL-3.0-only */
#include "../../src/detectors/detectors.h"
#include "../support/detector_test.h"

#define LEGACY "Ab7Cd9Ef.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2"
#define CURRENT "b10_" LEGACY

static void check(const br_detector *detector, const br_scan_ctx *ctx, bool verify,
                  const char *input, const char *key)
{
    br_results out = test_scan(detector, ctx, verify, input, strlen(input));
    CHECK(out.len == (size_t)(key != NULL));
    if (key) {
        const br_result *result = &out.items[0];
        CHECK(result->raw.len == strlen(key) && !memcmp(result->raw.data, key, result->raw.len));
        CHECK(!result->verified);
        if (verify)
            CHECK(result->verification_error &&
                  !strcmp(result->verification_error, "Baseten verification is not implemented"));
        else
            CHECK(!result->verification_error);
        br_json *part = NULL;
        CHECK(json_object_object_get_ex(result->secret_parts, "key", &part));
        CHECK(!strcmp(json_object_get_string(part), key));
        CHECK(json_object_object_get_ex(result->extra_data, "version", &part));
        CHECK(!strcmp(json_object_get_string(part), detector->version == 1 ? "1" : "2"));
        CHECK(json_object_object_get_ex(result->extra_data, "rotation_guide", &part));
    }
    br_results_clear(&out);
}

int main(void)
{
    const br_detector *v1 = NULL, *v2 = NULL;
    CHECK(!br_baseten_v1_init(&v1, NULL) && v1);
    CHECK(!br_baseten_v2_init(&v2, NULL) && v2);
    CHECK(br_detector_is_default(v1, NULL) && br_detector_is_default(v2, NULL));
    br_json *flags = json_object_new_object();
    CHECK(!json_object_object_add(flags, "BasetenDetectorEnabled", json_object_new_boolean(false)));
    CHECK(!br_detector_is_default(v1, flags) && !br_detector_is_default(v2, flags));
    json_object_put(flags);

    check(v1, NULL, false, "BASETEN_API_KEY=" LEGACY "\nbaseten " LEGACY, LEGACY);
    check(v1, NULL, false, LEGACY " # baseten", NULL);
    check(v1, NULL, false, "baseten " CURRENT, NULL);
    check(v1, NULL, false, "baseten " LEGACY "Z", NULL);
    check(v2, NULL, false, "Authorization: " CURRENT "\n" CURRENT, CURRENT);
    check(v2, NULL, false, "x" CURRENT, NULL);
    check(v2, NULL, false, CURRENT "Z", NULL);
    check(v2, NULL, false, "b10_Ab7Cd9E.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2", NULL);

    test_http http = {0};
    br_transport transport = test_transport(&http);
    br_scan_ctx ctx = {.transport = &transport};
    check(v1, &ctx, true, "baseten " LEGACY, LEGACY);
    check(v2, &ctx, true, CURRENT, CURRENT);
    CHECK(http.calls == 0 && http.releases == 0);
    return test_finish("Baseten");
}
