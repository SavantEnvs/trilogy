/* Packet framing state machine (packet_parser.h): 3-byte length + sequence id, multi-packet
 * continuation for 16 MiB payloads. Byte 0 seeds the chunk sizes, so the stream is fed in the
 * arbitrary pieces a socket read can return. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "trilogy.h"
#include "trilogy/packet_parser.h"

typedef struct {
    size_t bytes;
    uint8_t sink;
    int in_packet;
} state_t;

static int on_begin(void *u)
{
    state_t *s = u;
    s->in_packet = 1;
    return 0;
}

static int on_data(void *u, const uint8_t *buf, size_t len)
{
    state_t *s = u;
    for (size_t i = 0; i < len; i++)
        s->sink ^= buf[i];
    s->bytes += len;
    return 0;
}

static int on_end(void *u)
{
    state_t *s = u;
    s->in_packet = 0;
    return 1; /* like the client: stop after each complete packet */
}

static const trilogy_packet_parser_callbacks_t cbs = {on_begin, on_data, on_end};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    uint8_t chunk_seed = data[0];
    data++;
    size--;

    state_t st;
    memset(&st, 0, sizeof(st));
    trilogy_packet_parser_t parser;
    trilogy_packet_parser_init(&parser, &cbs);
    parser.user_data = &st;

    size_t pos = 0;
    unsigned k = 0;
    while (pos < size) {
        size_t chunk = (size_t)((chunk_seed >> (k++ % 8)) & 0x0f) + 1u;
        if (chunk > size - pos)
            chunk = size - pos;
        size_t off = 0;
        while (off < chunk) {
            int err = 0;
            size_t n = trilogy_packet_parser_execute(&parser, data + pos + off, chunk - off, &err);
            if (err < 0)
                return 0;
            if (n == 0 && err == 0)
                break;
            off += n;
        }
        pos += chunk;
    }
    return 0;
}
