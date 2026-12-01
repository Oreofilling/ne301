/*
 * communication.capabilities of ble_prov_config.c: the sections of this build
 * and the promise the declaration makes to config.set.
 */
#include <stdio.h>
#include <string.h>

#include "config_test_util.h"
#include "ct_prov_vectors.h"
#include "fake_backend.h"
#include "harness.h"

/// @brief A valid payload carrying every field the section declares.
static const struct {
    const char *name;
    const char *json;
} k_full_payloads[] = {
    {"wifi", PAYLOAD_WIFI_ALL},
    {"cellular", PAYLOAD_CELLULAR_ALL},
    {"halow", PAYLOAD_HALOW_ALL},
    {"ethernet", PAYLOAD_ETH_STATIC},
    {"comm", PAYLOAD_COMM_WIFI},
    {"mqtt", PAYLOAD_MQTT_ALL},
    {"webhook", PAYLOAD_WEBHOOK_ALL},
};

/// @brief The sections of the build, in declaration order.
static const struct {
    const char *name;
    const char *kind;
    bool scannable;
    const char *fields;    ///< comma separated
} k_sections[] = {
    {"wifi", "network", true, "ssid,password,bssid"},
#if NETIF_4G_CAT1_IS_ENABLE
    {"cellular", "network", false, "apn,username,password,pin,auth,roaming"},
#endif
#if NETIF_WIFI_HALOW_IS_ENABLE
    {"halow", "network", false, "ssid,password,country"},
#endif
#if NETIF_ETH_WAN_IS_ENABLE
    {"ethernet", "network", false, "ip_mode,ip,gateway,netmask"},
#endif
    {"comm", "selector", false, "type"},
    {"mqtt", "service", false, "enable,host,port,client_id,username,password,tls,topic,qos"},
    {"webhook", "service", false, "enable,url,secret"},
};

static const char *full_payload(const char *name)
{
    for (size_t i = 0; i < sizeof(k_full_payloads) / sizeof(k_full_payloads[0]); i++) {
        if (strcmp(k_full_payloads[i].name, name) == 0) {
            return k_full_payloads[i].json;
        }
    }
    return NULL;
}

/// @brief Compare a comma separated field list with the declared one, in order.
static void expect_fields(const cJSON *section, const char *csv, const char *ctx)
{
    char list[160];
    const cJSON *item = (item_of(section, "fields") != NULL) ? item_of(section, "fields")->child : NULL;
    int position = 0;

    snprintf(list, sizeof(list), "%s", csv);
    for (char *field = strtok(list, ","); field != NULL; field = strtok(NULL, ",")) {
        CHECK(item != NULL && cJSON_IsString(item) && strcmp(item->valuestring, field) == 0, ctx,
              "field %d should be %s", position, field);
        if (item == NULL) {
            return;
        }
        position++;
        item = item->next;
    }
    CHECK(item == NULL, ctx, "no field is declared after %s", csv);
}

static void declares_the_sections_of_this_build(void)
{
    const char *ctx = "capabilities";
    config_call_t call = caps_call();
    size_t count = sizeof(k_sections) / sizeof(k_sections[0]);

    expect_ok(&call, ctx);
    CHECK(cJSON_GetArraySize(item_of(call.data, "sections")) == (int)count, ctx, "%d sections declared",
          cJSON_GetArraySize(item_of(call.data, "sections")));
    for (size_t i = 0; i < count; i++) {
        cJSON *section = caps_section(&call, k_sections[i].name);
        cJSON *scannable = (section != NULL) ? item_of(section, "scannable") : NULL;

        CHECK(section != NULL, ctx, "section %s is declared", k_sections[i].name);
        if (section == NULL) {
            continue;
        }
        CHECK(cJSON_IsTrue(item_of(section, "configurable")), ctx, "%s is configurable", k_sections[i].name);
        CHECK(strcmp(item_of(section, "kind")->valuestring, k_sections[i].kind) == 0, ctx, "kind of %s",
              k_sections[i].name);
        CHECK(k_sections[i].scannable ? (scannable != NULL && cJSON_IsTrue(scannable)) : (scannable == NULL), ctx,
              "scannable flag of %s", k_sections[i].name);
        expect_fields(section, k_sections[i].fields, ctx);
    }
    call_free(&call);
}

static void reports_the_active_network(void)
{
    const char *ctx = "capabilities.current";
    static const struct {
        communication_type_t type;
        const char *network;    ///< NULL: no active network
    } rows[] = {
        {COMM_TYPE_WIFI, "wifi"},
        {COMM_TYPE_CELLULAR, "cellular"},
        {COMM_TYPE_HALOW, "halow"},
        {COMM_TYPE_POE, "ethernet"},
        {COMM_TYPE_NONE, NULL},
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        fake.current_type = rows[i].type;

        config_call_t call = caps_call();
        cJSON *current = item_of(call.data, "current");
        cJSON *network = item_of(current, "network");

        CHECK(cJSON_GetArraySize(current) == 1, ctx, "current has one key for type %u", (unsigned)rows[i].type);
        if (rows[i].network == NULL) {
            CHECK(cJSON_IsNull(network), ctx, "no network for type %u", (unsigned)rows[i].type);
        } else {
            CHECK(cJSON_IsString(network) && strcmp(network->valuestring, rows[i].network) == 0, ctx, "network %s",
                  rows[i].network);
        }
        call_free(&call);
    }
}

static void agrees_with_the_golden_ne301_shape(void)
{
    // The vector holds the shape of the protocol documentation. This firmware
    // declares everything it lists except webhook.header, and declares a
    // configurable Ethernet section with static IP fields instead of a
    // read-only one.
    const char *ctx = "env-resp-capabilities-ne301";
    cJSON *vector = harness_json_parse(k_env_resp_capabilities_ne301.json_text, ctx);
    config_call_t call = caps_call();
    const cJSON *documented = NULL;

    cJSON_ArrayForEach(documented, item_of(item_of(vector, "data"), "sections")) {
        const char *name = item_of(documented, "name")->valuestring;
        cJSON *actual = caps_section(&call, name);
        const cJSON *field = NULL;

        // a network section is only declared when the build has the interface
        bool expected = true;

        if (strcmp(name, "cellular") == 0) {
            expected = (NETIF_4G_CAT1_IS_ENABLE != 0);
        } else if (strcmp(name, "halow") == 0) {
            expected = (NETIF_WIFI_HALOW_IS_ENABLE != 0);
        } else if (strcmp(name, "ethernet") == 0) {
            expected = (NETIF_ETH_WAN_IS_ENABLE != 0);
        }
        CHECK((actual != NULL) == expected, ctx, "section %s is %sdeclared", name, expected ? "" : "not ");
        if (actual == NULL) {
            continue;
        }
        CHECK(strcmp(item_of(actual, "kind")->valuestring, item_of(documented, "kind")->valuestring) == 0, ctx,
              "kind of %s", name);
        cJSON_ArrayForEach(field, item_of(documented, "fields")) {
            bool header = (strcmp(name, "webhook") == 0) && (strcmp(field->valuestring, "header") == 0);

            CHECK(caps_has_field(actual, field->valuestring) != header, ctx, "field %s.%s is %sdeclared", name,
                  field->valuestring, header ? "" : "not ");
        }
    }

    cJSON *ethernet = caps_section(&call, "ethernet");

#if NETIF_ETH_WAN_IS_ENABLE
    CHECK(ethernet != NULL && cJSON_IsTrue(item_of(ethernet, "configurable")), ctx, "ethernet is configurable");
    if (ethernet != NULL) {
        expect_fields(ethernet, "ip_mode,ip,gateway,netmask", ctx);
    }
#else
    CHECK(ethernet == NULL, ctx, "no Ethernet interface: the section is not declared");
#endif
    call_free(&call);
    cJSON_Delete(vector);
}

static void accepts_every_field_it_declares(void)
{
    const char *ctx = "declared fields";
    config_call_t caps = caps_call();
    cJSON *section = NULL;

    cJSON_ArrayForEach(section, item_of(caps.data, "sections")) {
        const char *name = item_of(section, "name")->valuestring;
        const char *payload = full_payload(name);

        CHECK(payload != NULL, ctx, "no full payload for %s", name);
        if (payload == NULL) {
            continue;
        }
        char json[400];

        snprintf(json, sizeof(json), "{\"%s\":%s}", name, payload);
        config_call_t set = set_call(json, name);

        expect_ok(&set, name);
        CHECK(cJSON_GetArraySize(item_of(set.data, "stored")) == 1, name, "stored holds %s", name);
        call_free(&set);
    }
    call_free(&caps);
}

static void declared_networks_are_valid_comm_types(void)
{
    const char *ctx = "comm.type";
    config_call_t caps = caps_call();
    cJSON *section = NULL;

    cJSON_ArrayForEach(section, item_of(caps.data, "sections")) {
        cJSON *kind = item_of(section, "kind");

        if (!cJSON_IsString(kind) || strcmp(kind->valuestring, "network") != 0) {
            continue;
        }
        char json[80];

        snprintf(json, sizeof(json), "{\"comm\":{\"type\":\"%s\"}}", item_of(section, "name")->valuestring);
        config_call_t set = set_call(json, ctx);

        expect_ok(&set, json);
        call_free(&set);
    }
    call_free(&caps);
}

/// @brief Every section of the config schema.
static const char *const k_schema_sections[] = {"wifi", "cellular", "halow", "ethernet", "comm", "mqtt", "webhook"};

static void declares_exactly_the_writable_sections(void)
{
    config_call_t caps = caps_call();

    for (size_t i = 0; i < sizeof(k_schema_sections) / sizeof(k_schema_sections[0]); i++) {
        const char *name = k_schema_sections[i];
        char json[400];

        snprintf(json, sizeof(json), "{\"%s\":%s}", name, full_payload(name));
        config_call_t set = set_call(json, name);

        // a section the capabilities leave out cannot be written, and vice versa
        if (caps_section(&caps, name) != NULL) {
            expect_ok(&set, name);
        } else {
            expect_error(&set, CTPROV_ERR_SECTION_NOT_SUPPORTED, name);
            CHECK(calls_total() == 0, name, "the refused section reached the device services");
        }
        call_free(&set);
        fake_reset();
    }
    call_free(&caps);
}

static void comm_type_accepts_the_declared_networks_only(void)
{
    const char *ctx = "comm.type";
    static const char *const networks[] = {"wifi", "cellular", "halow", "ethernet"};
    // spellings outside the list of config schema section 7
    static const char *const aliases[] = {"wlan", "hw", "4g", "lte", "poe", "eth", "WiFi", ""};
    config_call_t caps = caps_call();

    for (size_t i = 0; i < sizeof(networks) / sizeof(networks[0]); i++) {
        char json[64];

        snprintf(json, sizeof(json), "{\"comm\":{\"type\":\"%s\"}}", networks[i]);
        config_call_t set = set_call(json, ctx);

        // only a network section of this build can be switched to
        if (caps_section(&caps, networks[i]) != NULL) {
            expect_ok(&set, json);
            CHECK(calls_total() == 1, json, "one preferred type stored");
        } else {
            expect_error(&set, CTPROV_ERR_INVALID_ARGUMENT, json);
            CHECK(calls_total() == 0, json, "nothing stored");
        }
        call_free(&set);
        fake_reset();
    }
    for (size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); i++) {
        char json[64];

        snprintf(json, sizeof(json), "{\"comm\":{\"type\":\"%s\"}}", aliases[i]);
        config_call_t set = set_call(json, ctx);

        expect_error(&set, CTPROV_ERR_INVALID_ARGUMENT, json);
        call_free(&set);
    }
    CHECK(calls_total() == 0, ctx, "no alias reached the device services");
    call_free(&caps);
}

void test_caps(void)
{
    fake_reset();
    declares_the_sections_of_this_build();
    reports_the_active_network();
    fake_reset();
    agrees_with_the_golden_ne301_shape();
    fake_reset();
    accepts_every_field_it_declares();
    fake_reset();
    declared_networks_are_valid_comm_types();
    fake_reset();
    declares_exactly_the_writable_sections();
    comm_type_accepts_the_declared_networks_only();
}
