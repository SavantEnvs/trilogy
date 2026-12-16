/* Stateful client harness, binary (prepared statement) protocol: connect, stmt_prepare, read
 * the parameter and column definitions, stmt_execute with NULL binds, read every binary row,
 * then stmt_reset and stmt_close. The fuzz input is the server's byte stream. */
#include "fake_sock.h"

static int read_defs(trilogy_conn_t *conn, trilogy_column_packet_t *cols, uint64_t n)
{
    int rc = TRILOGY_OK;
    for (uint64_t i = 0; i < n && rc == TRILOGY_OK; i++)
        rc = trilogy_read_full_column(conn, &cols[i]);
    return rc;
}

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

    trilogy_stmt_t stmt;
    memset(&stmt, 0, sizeof(stmt));
    trilogy_column_packet_t *params = NULL, *cols = NULL;
    trilogy_binary_value_t *binds = NULL, *vals = NULL;

    int rc = trilogy_connect_sock(&conn, sock);
    if (rc == TRILOGY_OK)
        rc = trilogy_stmt_prepare(&conn, "SELECT ?", 8, &stmt);
    if (rc != TRILOGY_OK)
        goto out;

    /* stmt.parameter_count / column_count are uint16 from the wire. */
    params = calloc(stmt.parameter_count + 1u, sizeof(*params));
    binds = calloc(stmt.parameter_count + 1u, sizeof(*binds));
    cols = calloc(stmt.column_count + 1u, sizeof(*cols));
    if (params == NULL || binds == NULL || cols == NULL)
        goto out;

    rc = read_defs(&conn, params, stmt.parameter_count);
    if (rc == TRILOGY_OK)
        rc = read_defs(&conn, cols, stmt.column_count);
    if (rc != TRILOGY_OK)
        goto out;

    for (uint16_t i = 0; i < stmt.parameter_count; i++) {
        binds[i].is_null = true;
        binds[i].type = TRILOGY_TYPE_NULL;
    }

    uint64_t column_count = 0;
    rc = trilogy_stmt_execute(&conn, &stmt, 0, binds, &column_count);
    if (rc == TRILOGY_OK) {
        if (column_count == 0 || column_count > FUZZ_MAX_COLUMNS)
            goto out;
        trilogy_column_packet_t *ecols = calloc(column_count, sizeof(*ecols));
        if (ecols == NULL)
            goto out;
        rc = read_defs(&conn, ecols, column_count);
        /* The binary row decoder takes the statement's own column count; size the
         * column and value arrays for it. */
        uint64_t n = column_count > stmt.column_count ? column_count : stmt.column_count;
        trilogy_column_packet_t *rcols = calloc(n + 1, sizeof(*rcols));
        vals = calloc(n + 1, sizeof(*vals));
        if (rcols != NULL && vals != NULL) {
            memcpy(rcols, ecols, column_count * sizeof(*ecols));
            while (rc == TRILOGY_OK)
                rc = trilogy_stmt_read_full_row(&conn, &stmt, rcols, vals);
        }
        free(rcols);
        free(ecols);
    }
    if (rc == TRILOGY_EOF || rc == TRILOGY_OK) {
        rc = trilogy_stmt_reset(&conn, &stmt);
        if (rc == TRILOGY_OK)
            trilogy_stmt_close(&conn, &stmt);
    }

out:
    free(params);
    free(binds);
    free(cols);
    free(vals);
    trilogy_free(&conn);
    return 0;
}
