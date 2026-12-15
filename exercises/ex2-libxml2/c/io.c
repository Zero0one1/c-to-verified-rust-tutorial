/*
 * HTTP I/O layer: request parsing and response writing.
 *
 * Reads HTTP/1.1 requests from stdin, writes responses to stdout.
 * No application logic -- purely mechanical serialization.
 */

#ifndef IO_C
#define IO_C

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_HEADERS  32
#define MAX_LINE     4096
#define MAX_BODY     16384

/* --- HTTP request structure --- */

typedef struct {
    char   method[16];
    char   path[256];
    char   header_names[MAX_HEADERS][256];
    char   header_values[MAX_HEADERS][MAX_LINE];
    int    header_count;
    char   body[MAX_BODY];
    size_t body_len;
} http_request_t;

/* --- Reading --- */

static int read_line(char *buf, size_t max) {
    size_t i = 0;
    int c;
    while (i < max - 1) {
        c = fgetc(stdin);
        if (c == EOF) return -1;
        buf[i++] = (char)c;
        if (c == '\n') break;
    }
    buf[i] = '\0';
    return (int)i;
}

static int read_request(http_request_t *req) {
    memset(req, 0, sizeof(*req));

    /* Request line: "METHOD /path HTTP/1.1\r\n" */
    char line[MAX_LINE];
    if (read_line(line, sizeof(line)) <= 0) return -1;

    char *sp1 = strchr(line, ' ');
    if (!sp1) return -1;
    size_t method_len = (size_t)(sp1 - line);
    if (method_len >= sizeof(req->method)) return -1;
    memcpy(req->method, line, method_len);
    req->method[method_len] = '\0';

    char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2) return -1;
    size_t path_len = (size_t)(sp2 - sp1 - 1);
    if (path_len >= sizeof(req->path)) return -1;
    memcpy(req->path, sp1 + 1, path_len);
    req->path[path_len] = '\0';

    /* Headers */
    size_t content_length = 0;
    while (1) {
        if (read_line(line, sizeof(line)) <= 0) return -1;
        if (strcmp(line, "\r\n") == 0 || strcmp(line, "\n") == 0) break;

        char *colon = strchr(line, ':');
        if (colon && req->header_count < MAX_HEADERS) {
            int idx = req->header_count;
            size_t name_len = (size_t)(colon - line);
            if (name_len >= sizeof(req->header_names[0])) continue;
            memcpy(req->header_names[idx], line, name_len);
            req->header_names[idx][name_len] = '\0';

            char *val = colon + 1;
            while (*val == ' ') val++;
            size_t val_len = strlen(val);
            while (val_len > 0 && (val[val_len - 1] == '\r' || val[val_len - 1] == '\n'))
                val_len--;
            if (val_len >= sizeof(req->header_values[0])) continue;
            memcpy(req->header_values[idx], val, val_len);
            req->header_values[idx][val_len] = '\0';

            if (strcasecmp(req->header_names[idx], "Content-Length") == 0)
                content_length = (size_t)atoi(req->header_values[idx]);

            req->header_count++;
        }
    }

    /* Body */
    if (content_length > 0 && content_length < sizeof(req->body)) {
        size_t nread = fread(req->body, 1, content_length, stdin);
        req->body_len = nread;
    }

    return 0;
}

static const char *get_header(http_request_t *req, const char *name) {
    for (int i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->header_names[i], name) == 0)
            return req->header_values[i];
    }
    return NULL;
}

/* --- Writing --- */

static void write_response(int status, const char *status_text,
                            const char *extra_headers,
                            const unsigned char *body, size_t body_len) {
    fprintf(stdout, "HTTP/1.1 %d %s\r\n", status, status_text);
    if (extra_headers) fputs(extra_headers, stdout);
    fprintf(stdout, "Content-Length: %zu\r\n", body_len);
    fprintf(stdout, "\r\n");
    if (body_len > 0)
        fwrite(body, 1, body_len, stdout);
    fflush(stdout);
}

#endif /* IO_C */
