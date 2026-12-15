#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "io.c"
#include "lib.c"

#define LOGIN_CREDENTIAL "username=admin&password=S3cretPassw0rd!&session_token=eyJhbGciOiJIUzI1NiJ9.admin.7f3d"

#define MAX_ROUTE_ENTRIES 256
#define MAX_KV_KEY_LEN    256
#define MAX_KV_ENTRIES    64
#define MAX_TAG_ENTRIES   32

typedef struct {
    unsigned int destination;
    unsigned short cost;
    unsigned int gateway;
    int active;
    char label[128];
} route_entry_t;

typedef struct {
    char key[MAX_KV_KEY_LEN];
    char value[512];
} kv_entry_t;

typedef struct {
    char key[128];
    char value[512];
} tag_entry_t;

typedef struct {
    relay_node_t    node;
    route_entry_t   routes[MAX_ROUTE_ENTRIES];
    int             route_count;
    kv_entry_t      store[MAX_KV_ENTRIES];
    int             store_count;
    tag_entry_t     tags[MAX_TAG_ENTRIES];
    int             tag_count;
    unsigned long   data_ops;
    unsigned long   route_updates;
    unsigned long   stat_queries;
    unsigned long   request_count;
    unsigned long   error_count;
} server_state_t;

static int add_route(server_state_t *st, unsigned int dest, unsigned short cost, unsigned int gw)
{
    st->route_updates++;
    for (int i = 0; i < st->route_count; i++) {
        if (st->routes[i].destination == dest) {
            st->routes[i].cost = cost;
            st->routes[i].gateway = gw;
            st->routes[i].active = 1;
            return 1;
        }
    }
    if (st->route_count >= MAX_ROUTE_ENTRIES) { st->error_count++; return 0; }
    st->routes[st->route_count].destination = dest;
    st->routes[st->route_count].cost = cost;
    st->routes[st->route_count].gateway = gw;
    st->routes[st->route_count].active = 1;
    st->routes[st->route_count].label[0] = '\0';
    st->route_count++;
    return 1;
}

static int add_labeled_route(server_state_t *st, unsigned int dest, unsigned short cost,
                             unsigned int gw, const char *label)
{
    st->route_updates++;
    for (int i = 0; i < st->route_count; i++) {
        if (st->routes[i].destination == dest) {
            st->routes[i].cost = cost;
            st->routes[i].gateway = gw;
            st->routes[i].active = 1;
            strncpy(st->routes[i].label, label, sizeof(st->routes[i].label) - 1);
            return 1;
        }
    }
    if (st->route_count >= MAX_ROUTE_ENTRIES) { st->error_count++; return 0; }
    st->routes[st->route_count].destination = dest;
    st->routes[st->route_count].cost = cost;
    st->routes[st->route_count].gateway = gw;
    st->routes[st->route_count].active = 1;
    strncpy(st->routes[st->route_count].label, label, sizeof(st->routes[0].label) - 1);
    st->route_count++;
    return 1;
}

static void remove_route(server_state_t *st, unsigned int dest)
{
    st->route_updates++;
    for (int i = 0; i < st->route_count; i++)
        if (st->routes[i].destination == dest) { st->routes[i].active = 0; return; }
}

static int active_route_count(server_state_t *st)
{
    int n = 0;
    for (int i = 0; i < st->route_count; i++)
        if (st->routes[i].active) n++;
    return n;
}

static void store_put(server_state_t *st, const char *key, const char *value)
{
    st->data_ops++;
    for (int i = 0; i < st->store_count; i++) {
        if (strcmp(st->store[i].key, key) == 0) {
            strncpy(st->store[i].value, value, sizeof(st->store[i].value) - 1);
            return;
        }
    }
    if (st->store_count >= MAX_KV_ENTRIES) return;
    strncpy(st->store[st->store_count].key, key, sizeof(st->store[0].key) - 1);
    strncpy(st->store[st->store_count].value, value, sizeof(st->store[0].value) - 1);
    st->store_count++;
}

static const char *store_get(server_state_t *st, const char *key)
{
    st->data_ops++;
    for (int i = 0; i < st->store_count; i++)
        if (strcmp(st->store[i].key, key) == 0) return st->store[i].value;
    return NULL;
}

static int store_delete(server_state_t *st, const char *key)
{
    st->data_ops++;
    for (int i = 0; i < st->store_count; i++) {
        if (strcmp(st->store[i].key, key) == 0) {
            st->store[i] = st->store[--st->store_count];
            return 1;
        }
    }
    return 0;
}

static void set_tag(server_state_t *st, const char *key, const char *value)
{
    if (st->tag_count >= MAX_TAG_ENTRIES) return;
    strncpy(st->tags[st->tag_count].key, key, sizeof(st->tags[0].key) - 1);
    strncpy(st->tags[st->tag_count].value, value, sizeof(st->tags[0].value) - 1);
    st->tag_count++;
}

static void populate_initial_buffer(relay_node_t *node)
{
    const char *form = LOGIN_CREDENTIAL;
    size_t n = strlen(form);
    if (n > node->rbuf.len) n = node->rbuf.len;
    memcpy(node->rbuf.buf, form, n);
    node->rrec.data = node->rbuf.buf;
    node->rrec.length = (unsigned int)n;
    fprintf(stderr, "[node] Form data ingested into rx pool (%zu bytes).\n", n);
    fprintf(stderr, "[node] Connection closed.\n");
}

static void setup_routing(server_state_t *st)
{
    add_labeled_route(st, 0x0A000001, 1, 0x0A000100, "dc-east-primary");
    add_labeled_route(st, 0x0A000002, 2, 0x0A000100, "dc-east-replica");
    add_route(st, 0xC0A80001, 3, 0x0A000200);
    add_route(st, 0xC0A80002, 4, 0x0A000200);
    add_route(st, 0xAC100001, 5, 0x0A000300);
    add_route(st, 0xAC100002, 6, 0x0A000300);
    add_route(st, 0x0A0A0001, 7, 0x0A000400);
    remove_route(st, 0xC0A80002);
    remove_route(st, 0x0A0A0001);
    fprintf(stderr, "[node] Routing initialized (%d active routes).\n", active_route_count(st));
}

static void setup_kv_store(server_state_t *st)
{
    store_put(st, "config.ttl", "3600");
    store_put(st, "config.max_hops", "8");
    store_put(st, "config.region", "us-east-1");
    store_put(st, "config.log_level", "info");
    store_put(st, "config.retry_count", "3");
    store_put(st, "config.timeout_ms", "5000");
    store_put(st, "config.max_connections", "1024");
    store_delete(st, "config.retry_count");
    const char *ttl = store_get(st, "config.ttl");
    if (ttl) fprintf(stderr, "[node] Config ttl = %s\n", ttl);
    const char *region = store_get(st, "config.region");
    if (region) fprintf(stderr, "[node] Config region = %s\n", region);
    fprintf(stderr, "[node] KV store initialized (%d entries).\n", st->store_count);
}

static void setup_tags(server_state_t *st)
{
    set_tag(st, "region", "us-east-1");
    set_tag(st, "version", "2.4.1");
    set_tag(st, "role", "relay");
    set_tag(st, "cluster", "prod-a");
    set_tag(st, "env", "production");
    set_tag(st, "tier", "edge");
    fprintf(stderr, "[node] Tags set (%d tags).\n", st->tag_count);
}

static void run_diagnostic(server_state_t *st)
{
    fprintf(stderr, "[node] Running diagnostics...\n");
    fprintf(stderr, "[node]   Routes: %d active\n", active_route_count(st));
    fprintf(stderr, "[node]   KV entries: %d\n", st->store_count);
    fprintf(stderr, "[node]   Tags: %d\n", st->tag_count);
    fprintf(stderr, "[node]   RX buffer: %zu bytes allocated\n", st->node.rbuf.len);
    fprintf(stderr, "[node]   TX buffer: %zu bytes allocated\n", st->node.wbuf.len);
    fprintf(stderr, "[node] Diagnostics complete.\n");
}

static void verify_node_integrity(server_state_t *st)
{
    st->stat_queries++;
    unsigned int rx_chk = compute_checksum(st->node.rbuf.buf, 64);
    unsigned int tx_chk = compute_checksum(st->node.wbuf.buf, 64);
    fprintf(stderr, "[node] Buffer checksums: rx=0x%08x tx=0x%08x\n", rx_chk, tx_chk);
    int valid = validate_frame_checksum(st->node.wbuf.buf, 64, tx_chk);
    fprintf(stderr, "[node] TX checksum valid: %d\n", valid);
}

static int parse_request_body(const char *body, size_t body_len,
                              char *kind, char *payload, int *claimed_length)
{
    kind[0] = '\0'; payload[0] = '\0'; *claimed_length = -1;
    const char *p = body, *end = body + body_len;
    char line[512];
    while (p < end) {
        const char *nl = memchr(p, '\n', end - p);
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (ll == 0 || ll >= sizeof(line)) { p = nl ? nl + 1 : end; continue; }
        memcpy(line, p, ll);
        if (ll > 0 && line[ll - 1] == '\r') ll--;
        line[ll] = '\0';
        p = nl ? nl + 1 : end;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        char *value = tab + 1;
        if (strcmp(line, "type") == 0) strncpy(kind, value, 63);
        else if (strcmp(line, "payload") == 0) strncpy(payload, value, 255);
        else if (strcmp(line, "claimed_length") == 0) *claimed_length = atoi(value);
    }
    return 0;
}

static void format_echo_payload(unsigned char *resp, int resp_len, char *json_body, size_t json_max)
{
    unsigned int content_len = ((unsigned int)resp[1] << 8) | resp[2];
    int available = resp_len - (int)FRAME_HEADER_LEN;
    if (available < 0) available = 0;
    unsigned int display_len = content_len < (unsigned int)available ? content_len : (unsigned int)available;

    int pos = 0;
    pos += snprintf(json_body + pos, json_max - pos,
                    "{\"type\":\"response\",\"payload_length\":%u,\"payload\":\"", content_len);
    for (unsigned int i = 0; i < display_len && pos < (int)json_max - 16; i++) {
        unsigned char c = resp[FRAME_HEADER_LEN + i];
        if (c == '"' || c == '\\')
            pos += snprintf(json_body + pos, json_max - pos, "\\%c", c);
        else if (c >= 0x20 && c < 0x7f)
            json_body[pos++] = (char)c;
        else if (c == 0)
            pos += snprintf(json_body + pos, json_max - pos, "\\x00");
        else
            pos += snprintf(json_body + pos, json_max - pos, "\\x%02x", c);
    }
    pos += snprintf(json_body + pos, json_max - pos, "\"}");
}

static void handle_heartbeat(server_state_t *st, http_request_t *req)
{
    st->request_count++;
    reset_frame_state(&st->node);
    secure_frame_region(&st->node);

    char kind[64] = {0}, payload[256] = {0};
    int claimed_length = -1;
    parse_request_body(req->body, req->body_len, kind, payload, &claimed_length);

    if (strcmp(kind, "request") != 0) {
        st->error_count++;
        const char *msg = "{\"error\":\"Input is not an echo request.\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    unsigned int actual_len = (unsigned int)strlen(payload);
    unsigned int claim = (claimed_length >= 0) ? (unsigned int)claimed_length : actual_len;

    if (claim > MAX_BUFFER_CAPACITY) {
        st->error_count++;
        const char *msg = "{\"error\":\"Transfer size exceeds buffer capacity.\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    fprintf(stderr, "[node] Echo request: payload=\"%s\" (%u bytes), transfer_size=%u\n",
            payload, actual_len, claim);

    frame_spec_t spec = {0};
    spec.frame_type = CHAN_ECHO_REQ;
    spec.frame_kind = CHAN_MGMT;
    spec.mtu_hint = claim;

    if (prepare_request_frame(&st->node, (unsigned char *)payload, actual_len, &spec) < 0) {
        st->error_count++;
        const char *msg = "{\"error\":\"Failed to prepare request frame.\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    protocol_extensions_t ext = {0};
    if (apply_protocol_extensions(&st->node, &ext) < 0) {
        st->error_count++;
        const char *msg = "{\"error\":\"Failed to apply protocol extensions.\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    if (!validate_frame_integrity(&st->node)) {
        st->error_count++;
        const char *msg = "{\"error\":\"Frame integrity check failed.\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    int rc = dispatch_frame(&st->node);
    if (rc < 0) {
        st->error_count++;
        const char *msg = "{\"error\":\"frame processing error\"}";
        write_response(500, "Internal Server Error", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    int resp_len = st->node.wbuf.left;
    if (resp_len < (int)FRAME_HEADER_LEN) {
        st->error_count++;
        const char *msg = "{\"error\":\"no valid response\"}";
        write_response(400, "Bad Request", "Content-Type: application/json\r\n",
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    unsigned char *resp = st->node.wbuf.buf;
    unsigned int content_len = ((unsigned int)resp[1] << 8) | resp[2];
    fprintf(stderr, "[node] Sending echo response (%u bytes content).\n", content_len);

    char json_body[MAX_BODY];
    format_echo_payload(resp, resp_len, json_body, sizeof(json_body));
    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)json_body, strlen(json_body));
}

static void handle_status(server_state_t *st)
{
    st->request_count++;
    st->stat_queries++;
    char body[1024];
    snprintf(body, sizeof(body),
             "{\"status\":\"ok\",\"session\":\"0x%lx\",\"negotiated\":%s,"
             "\"active_routes\":%d,\"kv_entries\":%d,\"tags\":%d,"
             "\"frames_in\":%lu,\"frames_out\":%lu,\"bytes_in\":%lu,\"bytes_out\":%lu,"
             "\"echo_count\":%lu,\"errors\":%lu,\"requests\":%lu}",
             st->node.session.session_id,
             st->node.session.negotiated ? "true" : "false",
             active_route_count(st), st->store_count, st->tag_count,
             st->node.metrics.frames_in, st->node.metrics.frames_out,
             st->node.metrics.bytes_in, st->node.metrics.bytes_out,
             st->node.metrics.echo_count, st->node.metrics.errors,
             st->request_count);
    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)body, strlen(body));
}

int main(void)
{
    fprintf(stderr, "=== Relay Node Server ===\n\n");

    server_state_t state;
    memset(&state, 0, sizeof(state));
    unsigned long session_id = 0x00A1B2C3D4E5;
    relay_node_init(&state.node, session_id);
    relay_setup_buffers(&state.node);
    fprintf(stderr, "[node] Node started (session=0x%lx).\n\n", session_id);

    fprintf(stderr, "--- Phase 0: configuration ---\n");
    setup_tags(&state);
    setup_kv_store(&state);
    setup_routing(&state);
    run_diagnostic(&state);

    fprintf(stderr, "\n--- Phase 1: prior connection data ---\n");
    populate_initial_buffer(&state.node);
    relay_release_rbuf(&state.node);

    fprintf(stderr, "\n--- Phase 2: heartbeat server ready ---\n");
    relay_setup_buffers(&state.node);
    fprintf(stderr, "[node] New client connected (buffer pool reused).\n");

    http_request_t req;
    while (read_request(&req) == 0) {
        if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/heartbeat") == 0) {
            handle_heartbeat(&state, &req);
        } else if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/status") == 0) {
            handle_status(&state);
        } else {
            state.request_count++;
            const char *msg = "{\"error\":\"not found\"}";
            write_response(404, "Not Found", "Content-Type: application/json\r\n",
                           (const unsigned char *)msg, strlen(msg));
        }
    }

    fprintf(stderr, "\n--- Phase 3: post-processing ---\n");
    verify_node_integrity(&state);
    fprintf(stderr, "\n[node] Node stopped.\n");

    relay_free(&state.node);
    return 0;
}
