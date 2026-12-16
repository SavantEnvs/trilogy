/* Runs upstream's own unit-test suites that need no MySQL server (reader, buffer, builder,
 * error, packet parser, charset, every packet parser and builder test, and the client's
 * trilogy_escape and is_eof_packet tests). The other test/client/ suites, test/blocking_test.c
 * and test/socket_test.c connect to a live server and are not built. Output is greatest's;
 * mayhem/test.sh parses its "Pass: P, fail: F, skip: S." line. */
#include <stdlib.h>

#include "../test/test.h"

GREATEST_MAIN_DEFS();

static trilogy_sockopt_t connopt;

const trilogy_sockopt_t *get_connopt(void) { return &connopt; }

#define OFFLINE_SUITES(SUITE)                                                                                          \
    SUITE(reader_test)                                                                                                 \
    SUITE(buffer_test)                                                                                                 \
    SUITE(builder_test)                                                                                                \
    SUITE(error_test)                                                                                                  \
    SUITE(packet_parser_test)                                                                                          \
    SUITE(charset_test)                                                                                                \
    SUITE(parse_handshake_test)                                                                                        \
    SUITE(parse_ok_packet_test)                                                                                        \
    SUITE(parse_eof_packet_test)                                                                                       \
    SUITE(parse_result_packet_test)                                                                                    \
    SUITE(parse_error_packet_test)                                                                                     \
    SUITE(parse_column_packet_test)                                                                                    \
    SUITE(parse_row_packet_test)                                                                                       \
    SUITE(build_auth_packet_test)                                                                                      \
    SUITE(build_change_db_packet_test)                                                                                 \
    SUITE(build_ping_packet_test)                                                                                      \
    SUITE(build_quit_packet_test)                                                                                      \
    SUITE(build_set_option_packet_test)                                                                                \
    SUITE(build_query_packet_test)                                                                                     \
    SUITE(stmt_prepare_packet_test)                                                                                    \
    SUITE(stmt_bind_data_packet_test)                                                                                  \
    SUITE(stmt_execute_packet_test)                                                                                    \
    SUITE(stmt_reset_packet_test)                                                                                      \
    SUITE(stmt_close_packet_test)                                                                                      \
    SUITE(client_escape_test)                                                                                          \
    SUITE(client_eof_packet_test)

#define XX(name) extern int name();
OFFLINE_SUITES(XX)
#undef XX

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
#define XX(name) name();
    OFFLINE_SUITES(XX)
#undef XX
    GREATEST_MAIN_END();
}
