/* Single-packet parsers of the server-to-client protocol (protocol.h). Byte 0 selects the
 * parser, bytes 1..4 are the negotiated capability flags (little endian) the ok/eof/err/
 * auth-switch parsers take, the rest is one packet payload. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "trilogy.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 5)
        return -1;
    uint8_t sel = data[0];
    uint32_t caps = (uint32_t)data[1] | ((uint32_t)data[2] << 8) | ((uint32_t)data[3] << 16) |
                    ((uint32_t)data[4] << 24);
    const uint8_t *buf = data + 5;
    size_t len = size - 5;

    switch (sel % 7) {
    case 0: {
        trilogy_handshake_t p;
        if (trilogy_parse_handshake_packet(buf, len, &p) == TRILOGY_OK) {
            /* The scramble is what auth hashes; read all of it. */
            volatile uint8_t sink = 0;
            for (size_t i = 0; i < sizeof(p.scramble); i++)
                sink ^= (uint8_t)p.scramble[i];
            (void)sink;
            (void)strlen(p.server_version);
            (void)strlen(p.auth_plugin);
        }
        break;
    }
    case 1: {
        trilogy_auth_switch_request_packet_t p;
        if (trilogy_parse_auth_switch_request_packet(buf, len, caps, &p) == TRILOGY_OK)
            (void)strlen(p.auth_plugin);
        break;
    }
    case 2: {
        trilogy_ok_packet_t p;
        trilogy_parse_ok_packet(buf, len, caps, &p);
        break;
    }
    case 3: {
        trilogy_eof_packet_t p;
        trilogy_parse_eof_packet(buf, len, caps, &p);
        break;
    }
    case 4: {
        trilogy_err_packet_t p;
        trilogy_parse_err_packet(buf, len, caps, &p);
        break;
    }
    case 5: {
        trilogy_result_packet_t p;
        trilogy_parse_result_packet(buf, len, &p);
        break;
    }
    default: {
        trilogy_stmt_ok_packet_t p;
        trilogy_parse_stmt_ok_packet(buf, len, &p);
        break;
    }
    }
    return 0;
}
