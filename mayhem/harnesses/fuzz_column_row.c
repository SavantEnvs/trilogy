/* Column-definition and row decoders (protocol.h): a result set's column packets, then one row
 * decoded both as a text row and as a binary (prepared statement) row against those columns.
 * Each column's charset goes through trilogy_encoding_from_charset, as a binding mapping server
 * charsets to its own encodings does.
 *
 * Layout: byte 0 = column count N (1..64) | field_list flag (bit 7); then N column packets,
 * each prefixed by a 2-byte little-endian length; the rest is the row packet. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "trilogy.h"

#define MAX_COLS 64

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    size_t ncols = (data[0] & 0x3f) + 1u;
    bool field_list = (data[0] & 0x80) != 0;
    size_t pos = 1;

    trilogy_column_packet_t cols[MAX_COLS];
    memset(cols, 0, sizeof(cols));

    for (size_t i = 0; i < ncols; i++) {
        if (size - pos < 2)
            return -1;
        size_t clen = (size_t)data[pos] | ((size_t)data[pos + 1] << 8);
        pos += 2;
        if (size - pos < clen)
            return -1;
        if (trilogy_parse_column_packet(data + pos, clen, field_list, &cols[i]) != TRILOGY_OK)
            return 0;
        (void)trilogy_encoding_from_charset(cols[i].charset);
        pos += clen;
    }

    const uint8_t *row = data + pos;
    size_t row_len = size - pos;

    trilogy_value_t vals[MAX_COLS];
    if (trilogy_parse_row_packet(row, row_len, ncols, vals) == TRILOGY_OK) {
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < ncols; i++)
            if (!vals[i].is_null && vals[i].data_len > 0)
                sink ^= ((const uint8_t *)vals[i].data)[vals[i].data_len - 1];
        (void)sink;
    }

    trilogy_binary_value_t bvals[MAX_COLS];
    trilogy_parse_stmt_row_packet(row, row_len, cols, ncols, bvals);
    return 0;
}
