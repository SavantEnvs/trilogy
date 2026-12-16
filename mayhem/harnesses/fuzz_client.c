/* Stateful client harness, text protocol: connect (handshake + auth, incl. auth switch and
 * caching_sha2 / RSA public-key exchange), ping, change_db, query, then read every column
 * definition and every text row of the result set. The fuzz input is the server's byte stream. */
#include "fake_sock.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    trilogy_conn_t conn;
    if (trilogy_init(&conn) != TRILOGY_OK)
        return 0;

    trilogy_sock_t *sock = fake_sock_new(data, size);
    if (sock == NULL) {
        trilogy_free(&conn);
        return 0;
    }

    int rc = trilogy_connect_sock(&conn, sock);
    if (rc == TRILOGY_OK)
        rc = trilogy_ping(&conn);
    if (rc == TRILOGY_OK)
        rc = trilogy_change_db(&conn, "test", 4);
    if (rc == TRILOGY_OK) {
        uint64_t column_count = 0;
        rc = trilogy_query(&conn, "SELECT 1", 8, &column_count);
        if (rc == TRILOGY_HAVE_RESULTS && column_count > 0 && column_count <= FUZZ_MAX_COLUMNS) {
            trilogy_column_t *cols = calloc(column_count, sizeof(*cols));
            trilogy_value_t *vals = calloc(column_count, sizeof(*vals));
            if (cols != NULL && vals != NULL) {
                rc = TRILOGY_OK;
                for (uint64_t i = 0; i < column_count && rc == TRILOGY_OK; i++)
                    rc = trilogy_read_full_column(&conn, &cols[i]);
                while (rc == TRILOGY_OK) {
                    rc = trilogy_read_full_row(&conn, vals);
                    if (rc == TRILOGY_OK) {
                        /* Touch every value so ASan sees reads past the packet buffer. */
                        volatile uint8_t sink = 0;
                        for (uint64_t i = 0; i < column_count; i++)
                            if (!vals[i].is_null && vals[i].data_len > 0)
                                sink ^= ((const uint8_t *)vals[i].data)[vals[i].data_len - 1];
                        (void)sink;
                    }
                }
            }
            free(cols);
            free(vals);
        }
        if (rc == TRILOGY_EOF || rc == TRILOGY_OK)
            trilogy_close(&conn);
    }

    trilogy_free(&conn);
    return 0;
}
