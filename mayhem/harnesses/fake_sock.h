/* In-memory trilogy_sock_t: the fuzz input is the byte stream a (malicious) MySQL server
 * sends; everything the client writes is discarded. read_cb returns 0 (EOF) once the input is
 * consumed, which trilogy reports as TRILOGY_CLOSED_CONNECTION. Never returns TRILOGY_AGAIN, so
 * the blocking API never waits. trilogy_free() calls close_cb, which frees the socket. */
#ifndef MAYHEM_FAKE_SOCK_H
#define MAYHEM_FAKE_SOCK_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "trilogy.h"

typedef struct {
    trilogy_sock_t base;
    const uint8_t *data;
    size_t len;
    size_t pos;
} fake_sock_t;

static int fake_connect(trilogy_sock_t *s) { (void)s; return TRILOGY_OK; }

static ssize_t fake_read(trilogy_sock_t *s, void *buf, size_t n)
{
    fake_sock_t *f = (fake_sock_t *)s;
    size_t left = f->len - f->pos;
    if (n > left)
        n = left;
    memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return (ssize_t)n;
}

static ssize_t fake_write(trilogy_sock_t *s, const void *buf, size_t n)
{
    (void)s;
    (void)buf;
    return (ssize_t)n;
}

static int fake_wait(trilogy_sock_t *s, trilogy_wait_t w) { (void)s; (void)w; return TRILOGY_OK; }
static int fake_shutdown(trilogy_sock_t *s) { (void)s; return TRILOGY_OK; }
static int fake_close(trilogy_sock_t *s)
{
    free(s->opts.password);
    free(s);
    return TRILOGY_OK;
}
static int fake_fd(trilogy_sock_t *s) { (void)s; return -1; }

static trilogy_sock_t *fake_sock_new(const uint8_t *data, size_t len)
{
    fake_sock_t *f = calloc(1, sizeof(*f));
    if (f == NULL)
        return NULL;
    f->base.connect_cb = fake_connect;
    f->base.read_cb = fake_read;
    f->base.write_cb = fake_write;
    f->base.wait_cb = fake_wait;
    f->base.shutdown_cb = fake_shutdown;
    f->base.close_cb = fake_close;
    f->base.fd_cb = fake_fd;
    /* Plain-text connection with credentials, so the auth paths (native, caching_sha2,
     * cleartext, auth switch) are reachable. No TLS: there is no real socket to upgrade. */
    f->base.opts.username = (char *)"root";
    /* Heap copy: client.c wipes the password (memset) once auth completes. */
    f->base.opts.password = strdup("password");
    if (f->base.opts.password == NULL) {
        free(f);
        return NULL;
    }
    f->base.opts.password_len = 8;
    f->base.opts.database = (char *)"test";
    f->base.opts.enable_cleartext_plugin = true;
    f->data = data;
    f->len = len;
    return &f->base;
}

/* Upper bound on server-supplied column counts the harness allocates value arrays for.
 * The column count is a lenenc integer from the wire; the caller (us) must size the array. */
#define FUZZ_MAX_COLUMNS 4096

#endif
