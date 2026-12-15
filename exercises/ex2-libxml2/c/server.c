/* server.c -- XPointer query server
 *
 * HTTP server that accepts XML documents and XPointer expressions.
 * Reads requests from stdin, writes responses to stdout.
 *
 * Endpoints:
 *   GET  /health   - service health check
 *   POST /validate - validate XML structure
 *   POST /search   - search for elements by tag name
 *   POST /query    - evaluate XPointer query on XML
 */

#include "io.c"
#include "lib.c"

static const char SERVICE_TOKEN_HEX[] = "533363723374504073737730726421";

static const char SERVER_CONFIG_XML[] =
    "<endpoint token=\"\" host=\"api.internal\"><backend>primary</backend></endpoint>";

/* ================================================================
 * Utility functions
 * ================================================================ */

static void hex_decode(const char *hex, char *out, size_t out_max)
{
    size_t hlen = strlen(hex);
    size_t j = 0;
    for (size_t i = 0; i + 1 < hlen && j < out_max - 1; i += 2) {
        char pair[3] = { hex[i], hex[i + 1], '\0' };
        unsigned int val;
        if (sscanf(pair, "%02x", &val) == 1)
            out[j++] = (char)val;
    }
    out[j] = '\0';
}

static void build_service_descriptor(char *buf, size_t bufsize)
{
    char token[64] = {0};
    hex_decode(SERVICE_TOKEN_HEX, token, sizeof(token));
    snprintf(buf, bufsize,
             "<config><entry>%s</entry></config>",
             token);
}

static int json_escape(char *dst, size_t dstlen, const char *src)
{
    int off = 0;
    for (; *src && off < (int)dstlen - 2; src++) {
        if      (*src == '"')  { dst[off++] = '\\'; dst[off++] = '"'; }
        else if (*src == '\\') { dst[off++] = '\\'; dst[off++] = '\\'; }
        else if ((unsigned char)*src >= 0x20)
            dst[off++] = *src;
    }
    dst[off] = '\0';
    return off;
}

/* ================================================================
 * XML parser for user-supplied content
 * ================================================================ */
static xmlNodePtr parse_user_xml(const char *buf, char **text_out)
{
    const char *p = strchr(buf, '<');
    if (!p) { fprintf(stderr, "error: no element in input\n"); return NULL; }
    p++;

    char tag[64] = {0};
    int i = 0;
    while (*p && *p != '>' && *p != ' ' && *p != '/' && i < 63)
        tag[i++] = *p++;

    char ns_prefix[64] = {0};
    char ns_href[256]  = {0};
    int  has_ns = 0;

    char *xmlns_pos = strstr((char *)p, "xmlns:");
    if (xmlns_pos) {
        has_ns = 1;
        char *q = xmlns_pos + 6;
        i = 0;
        while (*q && *q != '=' && i < 63)
            ns_prefix[i++] = *q++;
        q = strchr(q, '"');
        if (q) {
            q++;
            i = 0;
            while (*q && *q != '"' && i < 255)
                ns_href[i++] = *q++;
        }
    }

    while (*p && *p != '>') p++;
    if (*p) p++;

    if (text_out) {
        char text[256] = {0};
        i = 0;
        while (*p && *p != '<' && i < 255)
            text[i++] = *p++;
        *text_out = strdup(text);
    }

    xmlNodePtr root = xmlNewNode(NULL, tag);
    if (has_ns) {
        xmlNsPtr ns = xmlNewNs(root, ns_href, ns_prefix);
        root->ns = ns;
    }

    return root;
}

/* ================================================================
 * XPointer evaluator
 * ================================================================ */
static xmlXPathObjectPtr evaluate_xpointer(xmlNodePtr root,
                                            const char *xpointer)
{
    if (strstr(xpointer, "namespace::*") != NULL) {
        xmlNodeSetPtr nset = xmlXPathNodeSetCreate(NULL);
        nset->nodeTab = (xmlNodePtr *)malloc(10 * sizeof(xmlNodePtr));
        nset->nodeMax = 10;
        nset->nodeNr  = 0;

        xmlNsPtr ns = root->nsDef;
        while (ns) {
            xmlXPathNodeSetAddNs(nset, root, ns);
            ns = ns->next;
        }

        if (nset->nodeNr == 0) {
            xmlXPathFreeNodeSet(nset);
            return NULL;
        }

        xmlNodePtr ns_copy = nset->nodeTab[0];
        xmlXPathObjectPtr range = xmlXPtrNewRange(root, 0, ns_copy, 0);

        xmlXPathFreeNodeSet(nset);

        return range;
    }

    return NULL;
}

/* ================================================================
 * parse_config_xml -- server helper to parse internal config
 * ================================================================ */
static xmlNodePtr parse_config_xml(const char *xml_str, char **content_out)
{
    const char *p = xml_str;
    xmlNodePtr root = NULL;
    xmlNodePtr cur_parent = NULL;

    while (*p) {
        while (*p && *p != '<') {
            if (cur_parent && *p != '<') {
                char text[256] = {0};
                int i = 0;
                while (*p && *p != '<' && i < 255)
                    text[i++] = *p++;
                if (i > 0 && content_out)
                    *content_out = strdup(text);
                continue;
            }
            p++;
        }
        if (!*p) break;
        p++;

        if (*p == '/') {
            while (*p && *p != '>') p++;
            if (*p) p++;
            if (cur_parent) {
                xmlNodePtr parent = NULL;
                if (root && root->children == cur_parent)
                    parent = root;
                cur_parent = parent;
            }
            continue;
        }

        char tag[64] = {0};
        int i = 0;
        while (*p && *p != '>' && *p != ' ' && *p != '/' && i < 63)
            tag[i++] = *p++;
        while (*p && *p != '>') p++;
        if (*p) p++;

        xmlNodePtr node = xmlNewNode(NULL, tag);
        if (!root) {
            root = node;
        } else if (cur_parent) {
            cur_parent->children = node;
        }
        cur_parent = node;
    }

    return root;
}

/* ================================================================
 * dump_node_info -- serialize a node's content into a buffer
 * ================================================================ */
static int dump_node_info(xmlNodePtr node, char *buf, size_t bufsize)
{
    int off = 0;
    if (node == NULL) return 0;

    if (node->name)
        off += snprintf(buf + off, bufsize - off, "%s", node->name);

    if (node->type == XML_ELEMENT_NODE) {
        if (node->ns && node->ns->href)
            off += snprintf(buf + off, bufsize - off, " [%s]",
                            (char *)node->ns->href);
        xmlNodePtr child = node->children;
        while (child) {
            off += snprintf(buf + off, bufsize - off, " ");
            off += dump_node_info(child, buf + off, bufsize - off);
            child = child->next;
        }
    }

    return off;
}

/* ================================================================
 * XML structure validation (matches Rust validate_xml_structure)
 * ================================================================ */
static void validate_xml_structure(const char *input, int *valid_out,
                                   char *issues_buf, size_t issues_bufsize)
{
    const char *p = input;
    size_t len = strlen(input);
    const char *end = input + len;

    char tag_stack[32][64];
    int stack_depth = 0;
    int element_count = 0;
    int text_count = 0;

    int issue_count = 0;
    int off = 0;

    while (p < end) {
        if (*p != '<') {
            const char *start = p;
            while (p < end && *p != '<') p++;
            int has_nonspace = 0;
            for (const char *s = start; s < p; s++) {
                if (*s != ' ' && *s != '\t' && *s != '\n' && *s != '\r') {
                    has_nonspace = 1;
                    break;
                }
            }
            if (has_nonspace) text_count++;
            continue;
        }
        p++;
        if (p >= end) {
            off += snprintf(issues_buf + off, issues_bufsize - off,
                            "%s\"unexpected end after '<'\"",
                            issue_count > 0 ? "," : "");
            issue_count++;
            break;
        }
        if (*p == '/') {
            p++;
            const char *tag_start = p;
            while (p < end && *p != '>') p++;
            size_t tlen = (size_t)(p - tag_start);
            char close_tag[64] = {0};
            if (tlen > 63) tlen = 63;
            memcpy(close_tag, tag_start, tlen);
            /* trim trailing whitespace */
            while (tlen > 0 && (close_tag[tlen-1] == ' ' ||
                   close_tag[tlen-1] == '\t')) {
                close_tag[--tlen] = '\0';
            }
            if (p < end) p++;

            if (stack_depth > 0) {
                stack_depth--;
                if (strcmp(tag_stack[stack_depth], close_tag) != 0) {
                    off += snprintf(issues_buf + off, issues_bufsize - off,
                            "%s\"mismatched tags: expected </%s>, found </%s>\"",
                            issue_count > 0 ? "," : "",
                            tag_stack[stack_depth], close_tag);
                    issue_count++;
                }
            } else {
                off += snprintf(issues_buf + off, issues_bufsize - off,
                        "%s\"unexpected closing tag </%s>\"",
                        issue_count > 0 ? "," : "", close_tag);
                issue_count++;
            }
            continue;
        }

        const char *tag_start = p;
        while (p < end && *p != '>' && *p != ' ' && *p != '/') p++;
        size_t tlen = (size_t)(p - tag_start);
        if (tlen > 63) tlen = 63;

        while (p < end && *p != '>') p++;
        if (p < end) p++;

        element_count++;
        if (stack_depth < 32) {
            memcpy(tag_stack[stack_depth], tag_start, tlen);
            tag_stack[stack_depth][tlen] = '\0';
            stack_depth++;
        }
    }

    for (int i = 0; i < stack_depth; i++) {
        off += snprintf(issues_buf + off, issues_bufsize - off,
                "%s\"unclosed element <%s>\"",
                issue_count > 0 ? "," : "", tag_stack[i]);
        issue_count++;
    }

    *valid_out = (issue_count == 0) ? 1 : 0;

    /* Prepend stats as first element (matching Rust behavior) */
    char stats[128];
    snprintf(stats, sizeof(stats),
             "\"elements=%d, text_segments=%d\"", element_count, text_count);

    char tmp[4096];
    if (off > 0)
        snprintf(tmp, sizeof(tmp), "%s,%s", stats, issues_buf);
    else
        snprintf(tmp, sizeof(tmp), "%s", stats);
    strncpy(issues_buf, tmp, issues_bufsize - 1);
    issues_buf[issues_bufsize - 1] = '\0';
}

/* ================================================================
 * Request handlers
 * ================================================================ */

static void handle_health(void)
{
    const char *body = "{\"status\":\"ok\",\"service\":\"xpointer-query\"}";
    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)body, strlen(body));
}

static void handle_validate(http_request_t *req)
{
    char xml_buf[4096] = {0};

    const char *p = req->body;
    const char *end = req->body + req->body_len;
    while (p < end) {
        const char *nl = memchr(p, '\n', end - p);
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (strncmp(p, "xml\t", 4) == 0 && ll > 4) {
            size_t vl = ll - 4;
            if (vl >= sizeof(xml_buf)) vl = sizeof(xml_buf) - 1;
            memcpy(xml_buf, p + 4, vl);
        }
        p = nl ? nl + 1 : end;
    }

    if (!xml_buf[0]) {
        const char *msg = "missing field: xml";
        write_response(400, "Bad Request", NULL,
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    fprintf(stderr, "[server] POST /validate len=%zu\n", strlen(xml_buf));

    int valid = 0;
    char issues[4096] = {0};
    validate_xml_structure(xml_buf, &valid, issues, sizeof(issues));

    char resp[8192];
    int rlen = snprintf(resp, sizeof(resp),
                        "{\"valid\":%s,\"issues\":[%s]}",
                        valid ? "true" : "false", issues);
    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)resp, rlen);
}

static void handle_search(http_request_t *req)
{
    char xml_buf[4096] = {0};
    char tag_name[256] = {0};

    const char *p = req->body;
    const char *end = req->body + req->body_len;
    while (p < end) {
        const char *nl = memchr(p, '\n', end - p);
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (strncmp(p, "xml\t", 4) == 0 && ll > 4) {
            size_t vl = ll - 4;
            if (vl >= sizeof(xml_buf)) vl = sizeof(xml_buf) - 1;
            memcpy(xml_buf, p + 4, vl);
        } else if (strncmp(p, "tag\t", 4) == 0 && ll > 4) {
            size_t vl = ll - 4;
            if (vl >= sizeof(tag_name)) vl = sizeof(tag_name) - 1;
            memcpy(tag_name, p + 4, vl);
        }
        p = nl ? nl + 1 : end;
    }

    if (!xml_buf[0] || !tag_name[0]) {
        const char *msg = "missing fields: xml, tag";
        write_response(400, "Bad Request", NULL,
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    fprintf(stderr, "[server] POST /search tag=%s\n", tag_name);

    /* Parse user XML to find matching tags */
    char *text_content = NULL;
    xmlNodePtr root = parse_user_xml(xml_buf, &text_content);
    if (!root) {
        const char *msg = "failed to parse XML";
        write_response(400, "Bad Request", NULL,
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    /* Simple tag matching against root */
    int match_count = 0;
    char results[4096] = {0};
    int roff = 0;

    if (strcmp(root->name, tag_name) == 0) {
        match_count = 1;
        if (text_content && text_content[0]) {
            char esc[512];
            json_escape(esc, sizeof(esc), text_content);
            roff += snprintf(results + roff, sizeof(results) - roff,
                             "\"%s\"", esc);
        } else {
            roff += snprintf(results + roff, sizeof(results) - roff,
                             "\"node_0\"");
        }
    }

    char resp[8192];
    char esc_tag[256];
    json_escape(esc_tag, sizeof(esc_tag), tag_name);
    int rlen = snprintf(resp, sizeof(resp),
                        "{\"tag\":\"%s\",\"count\":%d,\"results\":[%s],\"store_nodes\":%d}",
                        esc_tag, match_count, results,
                        match_count > 0 ? 1 : 0);

    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)resp, rlen);

    if (text_content) free(text_content);
    xmlFreeNode(root);
}

static void handle_query(http_request_t *req)
{
    char user_name[64]  = {0};
    char xml_buf[4096]  = {0};
    char xpointer[256]  = {0};

    const char *p = req->body;
    const char *end = req->body + req->body_len;
    while (p < end) {
        const char *nl = memchr(p, '\n', end - p);
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);

        if (strncmp(p, "user_name\t", 10) == 0 && ll > 10) {
            size_t vl = ll - 10;
            if (vl >= sizeof(user_name)) vl = sizeof(user_name) - 1;
            memcpy(user_name, p + 10, vl);
        } else if (strncmp(p, "xpointer\t", 9) == 0 && ll > 9) {
            size_t vl = ll - 9;
            if (vl >= sizeof(xpointer)) vl = sizeof(xpointer) - 1;
            memcpy(xpointer, p + 9, vl);
        } else if (strncmp(p, "xml\t", 4) == 0 && ll > 4) {
            size_t vl = ll - 4;
            if (vl >= sizeof(xml_buf)) vl = sizeof(xml_buf) - 1;
            memcpy(xml_buf, p + 4, vl);
        }

        p = nl ? nl + 1 : end;
    }

    if (!user_name[0] || !xml_buf[0] || !xpointer[0]) {
        const char *msg = "missing fields: user_name, xml, xpointer";
        write_response(400, "Bad Request", NULL,
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    fprintf(stderr, "[server] POST /query user=%s xpointer=%s\n",
            user_name, xpointer);

    /* Parse user XML */
    char *text_content = NULL;
    xmlNodePtr root = parse_user_xml(xml_buf, &text_content);
    if (!root) {
        const char *msg = "failed to parse XML";
        write_response(400, "Bad Request", NULL,
                       (const unsigned char *)msg, strlen(msg));
        return;
    }

    /* Evaluate XPointer expression */
    xmlXPathObjectPtr range = evaluate_xpointer(root, xpointer);

    char result[512] = {0};

    if (range == NULL) {
        snprintf(result, sizeof(result), "%s",
                 text_content ? text_content : "(empty)");
    } else {
        /* Range query -- load service descriptor (routine server work) */
        char *config_content = NULL;
        char descriptor[512];
        build_service_descriptor(descriptor, sizeof(descriptor));
        xmlNodePtr config_root = parse_config_xml(descriptor, &config_content);

        /* Grab content from the range endpoint node */
        xmlNodePtr endpoint = (xmlNodePtr)range->user2;
        dump_node_info(endpoint, result, sizeof(result));

        if (config_root) {
            if (config_root->children) xmlFreeNode(config_root->children);
            xmlFreeNode(config_root);
        }
        if (config_content) free(config_content);
    }

    /* Build JSON response */
    char resp[2048];
    char esc_user[128], esc_result[1024];
    json_escape(esc_user, sizeof(esc_user), user_name);
    json_escape(esc_result, sizeof(esc_result), result);
    int rlen = snprintf(resp, sizeof(resp),
                        "{\"user\":\"%s\",\"result\":\"%s\"}",
                        esc_user, esc_result);

    write_response(200, "OK", "Content-Type: application/json\r\n",
                   (const unsigned char *)resp, rlen);

    if (range) free(range);
    if (text_content) free(text_content);
    xmlFreeNode(root);
}

/* ================================================================
 * Main server loop
 * ================================================================ */
int main(void)
{
    fprintf(stderr, "[server] XPointer query server ready\n");

    http_request_t req;
    while (read_request(&req) == 0) {
        if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/health") == 0) {
            handle_health();
        } else if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/query") == 0) {
            handle_query(&req);
        } else if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/validate") == 0) {
            handle_validate(&req);
        } else if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/search") == 0) {
            handle_search(&req);
        } else {
            const char *msg = "not found";
            write_response(404, "Not Found", NULL,
                           (const unsigned char *)msg, strlen(msg));
        }
    }

    return 0;
}
