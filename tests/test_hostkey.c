/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"

static const char EXPECTED_RSA_HOSTKEY[] =
    "AAAAB3NzaC1yc2EAAAABIwAAAQEArrr/JuJmaZligyfS8vcNur+mWR2ddDQtVdhHzdKU"
    "UoR6/Om6cvxpe61H1YZO1xCpLUBXmkki4HoNtYOpPB2W4V+8U4BDeVBD5crypEOE1+7B"
    "Am99fnEDxYIOZq2/jTP0yQmzCpWYS3COyFmkOL7sfX1wQMeW5zQT2WKcxC6FSWbhDqrB"
    "eNEGi687hJJoJ7YXgY/IdiYW5NcOuqRSWljjGS3dAJsHHWk4nJbhjEDXbPaeduMAwQU9"
    "i6ELfP3r+q6wdu0P4jWaoo3De1aYxnToV/ldXykpipON4NPamsb6Ph2qlJQKypq7J4iQ"
    "gkIIbCU1A31+4ExvcIVoxLQw/aTSbw==";

static const char EXPECTED_ECDSA_HOSTKEY[] =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBFu57owltkH3tjy9l"
    "Mf373ssUZChB+EdIQll9W0ZJQJj6RU23W7jW00DVf1MOd6sidSD9SrBB9yHUQEUH5n8mz"
    "6QT+Aj7hoA3uZ+PL4JxFRiBA0fJrfVYuLFlU0o8JeQSg==";

static const char EXPECTED_ED25519_HOSTKEY[] =
    "AAAAC3NzaC1lZDI1NTE5AAAAIO7Dhx/ox7Xoi/sg2GrR7j2x5NxvTGKnMH3wifd6UPCx";

static const char EXPECTED_MLDSA44_ED25519_HOSTKEY[] = {
    'A', 'A', 'A', 'A', 'E', '3', 'N', 'z', 'a', 'C',
    '1', 't', 'b', 'G', 'R', 'z', 'Y', 'T', 'Q', '0',
    'L', 'W', 'V', 'k', 'M', 'j', 'U', '1', 'M', 'T',
    'k', 'A', 'A', 'A', 'V', 'A', 'h', 'L', 'V', 'Y',
    'X', 'B', 'T', 'v', 'g', 'l', 'X', 'K', 't', 'w',
    '8', 'B', 'g', '5', 'g', 'F', 'J', '2', 'x', 'x',
    'K', 'S', '4', 'Z', 'r', 'Q', 'I', 'P', 'n', '4',
    'V', '+', 'V', '8', 'v', 'g', '3', 'D', '9', 'k',
    'I', 'J', 'E', 'Q', 'J', 'Y', 'U', 'g', 'G', 'h',
    'J', 'W', 'x', 'P', 'c', 'r', 'L', 'D', 'K', 'k',
    'Q', 'D', 'a', 'w', 'N', 'k', 'C', 'J', 'R', 'B',
    'z', 'u', '9', '2', 'b', 'l', 'o', 'v', '2', '9',
    'i', 'T', 'N', 'f', 'w', 'B', 'W', 'i', '2', 'J',
    '4', 'h', '2', 'Q', 'u', 'L', 'Q', 'T', 'c', 'F',
    'Q', '5', 'A', 'R', 'H', 'M', 'D', 'R', 'q', 'F',
    'g', 'G', 'S', 'P', 'N', '1', 'c', '1', 'e', '4',
    'l', 's', 'O', 'T', '6', 'D', '2', 'I', 'E', '8',
    'Q', 'C', 'E', 'w', 'W', 'o', '4', 'S', '6', 'T',
    'c', 'A', '0', 'f', 'w', 'X', 'w', '2', 'Z', '/',
    'A', 'q', 'P', 'h', 'w', 'Y', '1', 'i', 'O', 'H',
    'q', 'L', '/', '+', 'v', 'C', 'u', '8', 'f', 'V',
    'z', '4', '1', 'u', 'u', 'R', 'j', 'j', '3', 'b',
    'R', 'U', 'l', 'Z', 'j', 'm', '2', 'j', 'Z', 'b',
    'L', 'O', '5', 'x', '5', '8', '9', '5', 'X', 'H',
    '1', 'h', '6', 'J', 'N', 'b', 'g', 'B', '5', 's',
    'E', '2', 'u', 'Y', 'x', 'v', 'N', 'Y', 'G', 'T',
    'g', 'L', 'c', 'S', '8', '/', 'j', '9', '5', 'l',
    'X', 'k', 'e', 'Q', 'A', '7', 'w', 'Q', 'T', 'F',
    '7', 'J', 'r', 'n', 'H', 'q', 'd', 'O', 'U', 'r',
    'B', 'f', '7', 'm', '0', 'w', '3', 'n', 'X', 'u',
    'D', 'i', 'f', 'c', 'l', 'd', 'R', 'C', 'l', 'p',
    '3', 'Q', 'm', '8', 'Y', 'Q', 'K', 'b', '9', 's',
    'M', 'd', '6', 'P', 'r', 'H', 'd', 'F', 'A', 'w',
    '7', 'X', 'Q', 'O', 's', 'A', 'c', 'A', '3', 'N',
    'Z', 'u', '8', 'H', 'I', '3', '7', 'g', 'i', '2',
    'R', '/', 'w', 'O', 'L', 'J', 'E', 'A', 'f', 'H',
    'X', 'z', 'b', 'a', 'U', 'I', 't', 'm', 'V', 'W',
    'G', 'l', 'D', 'B', 's', 'y', 'P', 'J', '0', 'D',
    's', 'J', 'w', 'b', 'h', 'V', 'z', 'P', 't', 'o',
    '9', 'h', 'O', 'Y', '7', '5', 'a', '5', 'u', 'B',
    'l', 'j', '5', 'w', 'D', 'T', 's', 'G', 'm', 'B',
    'S', 'J', 'B', 'd', 'Z', 'X', '7', 'O', 'W', 'Z',
    '3', '8', 'u', 'K', '0', 'P', 'i', 'A', 'Q', 'p',
    '9', 'U', 'F', 'q', 'Z', 'h', 'x', 'C', 'C', 'p',
    'x', 'E', 'R', '+', '0', '2', 'S', 'g', 'e', 'g',
    '9', 'l', 'g', 'K', 'T', 's', 'V', 'g', 'D', 'N',
    'G', '+', 'R', 't', 'y', 'v', 'I', 'M', 'X', 'w',
    'w', 'B', 'X', 'F', 'X', 'x', 'n', '3', 'G', 'm',
    'N', 'r', 'm', 'i', 'k', 'O', 'L', 'r', '+', 'Z',
    '7', 'e', 'M', 'B', 'h', 'R', 'V', 'd', 'Z', 'f',
    '+', 'W', 'a', 'w', 'k', 'c', 'H', 'l', '5', 'N',
    '/', 'A', 'c', '4', 'n', 't', 'd', 'q', '2', 'c',
    'R', '9', 'O', '9', '5', 'E', 'C', '+', 'b', 'n',
    '3', '/', 'y', '+', 'h', '5', '3', 'x', 'r', '/',
    'o', 'p', 'c', 'd', 'U', '4', 'I', 'E', '1', 'N',
    'g', '1', '8', 's', 'b', 'p', 'c', 'd', 'N', 'a',
    'f', 'j', 'C', 'P', 'V', 'S', 'A', 'f', 'b', 'g',
    'v', '1', 'n', '8', 'e', 'Y', 'T', 'r', '/', 'v',
    'b', 'V', 'N', 'O', 'T', 't', 'M', 'g', 'T', 'N',
    'i', '6', '4', 'i', '0', 'Q', 'A', 'C', '6', 'G',
    '7', '2', 'r', 'K', 'a', '3', 'b', 'B', '6', 'J',
    'K', 'v', 'b', 'k', 't', 'i', 'E', 'r', 'c', 'S',
    '6', '0', 'k', 'G', 'K', 'U', 'E', 'J', 'q', 'P',
    'J', 'E', 'A', '+', 'N', 'C', 'd', 'S', '+', '6',
    'N', 'V', 'l', 'k', 'o', 't', 'F', 'l', 'Y', 'X',
    'v', 'K', 'd', '4', 'a', 'q', 'F', 'I', 'b', 'g',
    'h', 'H', '1', 'p', 'r', '8', 'I', 'S', '+', 'q',
    'l', 'u', 'o', 'U', 'U', 'f', 'H', 'z', 'y', 'E',
    '1', 'H', 'm', 'Q', 'R', 'Z', 'd', 'Y', '2', '3',
    'V', '3', '0', 'p', '4', 't', 'H', 'Y', 'v', 'u',
    'j', 'K', 'k', 'Q', 'h', 'c', 'p', 'F', '6', 'k',
    '6', 'W', 'k', 'C', 'N', 'G', 'X', '5', '4', '0',
    'B', 'S', 'i', 'L', '8', 'a', '+', '9', 's', 'n',
    'g', '4', 'O', '8', '2', 'q', 'J', 'B', '5', 'R',
    'E', 'a', 'd', 'E', '/', 'P', 'S', 'B', 't', 'a',
    't', 'f', '4', 'q', 'a', 'i', 'P', 'm', 'h', '/',
    '7', 'p', 'b', 'w', 'D', 'f', 'T', 'H', 'L', '3',
    'Z', '0', 'v', 'e', '4', 'h', 'e', 'Q', 'S', 'a',
    '/', 'X', 'B', 'r', 'r', 'L', 'a', 'r', '1', 'U',
    '2', 'J', 'Y', '5', 'P', 'o', 'W', 'S', 'v', 'N',
    'j', 'y', '/', 'M', '+', 'a', 'i', '2', 'v', 'q',
    'm', 'o', 'V', 'S', 'r', 'b', 'R', 'W', 'D', 'E',
    'D', 'W', 'E', '7', '7', 'J', '7', '0', 'Y', 'e',
    'v', 'Q', 'u', 'N', 'R', 'E', 'D', 'G', 'w', 'X',
    'P', 'V', 'h', '2', 'v', 'P', 'd', 'T', 'u', 'M',
    '3', 'X', 'J', 'W', 'o', 'J', 'm', 'W', 'p', 'Z',
    'F', 'Q', '9', 'L', 'R', '8', 'T', '/', '1', 'e',
    'q', 'U', 'l', 'H', 'e', 'j', 'b', 'c', 'Y', 'h',
    '3', 'I', '/', 'S', 'z', 'h', '2', '0', '7', '0',
    'L', 'r', 'K', 'b', 'x', 'p', 'W', 'T', 'S', 'E',
    '5', '5', 'i', 'K', 'm', 'K', 'g', 'Z', '9', 'P',
    'w', '3', 'P', 'X', '7', '6', 'i', 'X', '6', 'C',
    'I', 'Y', 'e', 't', 'B', 'v', 'm', 'h', 'n', 'A',
    '/', 'a', '1', 'U', 'K', 'O', 'Q', 's', 'S', 'v',
    'x', 'm', 'G', 'e', 'w', 'a', 'X', 'b', 'Y', 'G',
    'g', 'P', 'f', 'W', 'y', 'Q', 'b', 'J', '+', 'A',
    '+', '3', 'X', '2', '1', 'L', 'x', 'G', 'm', 'Z',
    'v', 'N', '3', 'j', 'z', '1', 'U', 'q', 'i', 'i',
    'k', 'Z', 'w', 'O', 'b', 'u', 'P', 'F', 'X', 'F',
    'j', '6', 'j', 'W', '1', 'T', '2', 's', 'o', 'Q',
    'o', 'j', 'G', 'F', '1', 'C', 'I', '0', '3', 'f',
    'w', 'q', 'i', '1', 'N', 'p', 'u', 'r', 'o', '5',
    'e', 'w', '2', 'y', 'i', 'R', '/', 'B', 'Y', 'F',
    '4', '8', 'm', 'M', 'M', '0', 'v', 'm', 'K', 'V',
    'D', 'V', 'a', 'U', 'B', '6', 'S', 'B', 'H', 'x',
    'X', 'M', 'i', '+', 'K', 'r', '+', 'e', 'g', 'v',
    'k', 'b', 'Y', '+', 'z', '5', 'N', 'j', 'U', 'b',
    'J', 'S', '4', '5', 'P', 'c', 'd', 'J', 'Y', 'b',
    'I', 'v', 'h', 'U', 'r', 'N', 'w', 't', 'i', 'm',
    'b', 'T', 's', 'k', 'h', 'O', 'q', 'y', '7', 'm',
    's', '/', '6', 'M', 'O', 'I', 'c', 'x', 'G', 'r',
    'X', 'q', 'b', 'o', 'f', 'e', '+', 'a', '2', 'I',
    'U', 'p', 'h', 'Y', '8', 'n', 'L', '9', '7', 'T',
    'A', '1', 'q', 'B', 'w', 'h', 'F', 'f', 'd', 'L',
    'D', 'V', '7', 'X', 'b', 'v', 'A', 'm', 't', 'Q',
    'z', 'q', 'c', 'T', 'f', '+', 'e', 'I', '1', 'W',
    '6', 'F', 'k', 'p', 'u', 'w', 'E', 'G', 'e', 'X',
    'K', 'F', 'B', 'l', 'R', 'B', 't', 'e', 'M', 'x',
    'G', 'h', 'Y', 'A', 'x', 'o', 'R', '8', '8', 'e',
    'L', '0', 'o', '7', 'T', 'B', 'E', 'B', 'd', 'h',
    'c', 't', 'G', 'F', 'C', 'Q', 'h', 'p', 'Y', 'E',
    '5', 'I', 'M', '/', 'q', 'F', 'r', 'w', 'd', '2',
    'L', 'B', 'c', '2', 'e', 'O', 'g', 'a', '7', 'e',
    'E', 'a', 'o', 'N', '0', 'B', 'U', 'm', 'c', 'H',
    'X', 'n', 'J', 'g', 'Z', 'U', 'c', '2', 'H', 'O',
    'l', '3', 'j', 'U', 'Y', 'P', '6', '5', '1', 'B',
    'p', 'T', '4', 'k', '4', 'M', 't', '8', 'C', 'M',
    'J', 'J', 'F', 'j', 'L', '+', 'G', 'f', 'B', 'P',
    'Q', 'V', 'u', 'M', 'w', '5', 'J', 'Y', '1', '1',
    'Z', 'c', 's', '1', 'e', '1', 'F', 'n', '2', 'J',
    'c', 'H', 'H', 'z', 'V', 'r', 'P', 'V', 'E', 'L',
    'm', 'l', '9', 'J', 'd', 'v', 'k', 'E', '1', '9',
    'W', 'E', 'i', 'D', 'd', 'A', '1', 'x', 'O', 'V',
    '9', 'u', 'a', 'h', '0', 'x', 'y', 'B', 'V', 'm',
    'c', 'a', 'H', 'P', 'k', 'V', 'V', 'M', 'm', 'S',
    'i', 'f', 'G', '5', 'I', 'q', 'I', '/', 'R', 'r',
    'e', 'A', '1', 'w', 'x', 's', 's', 'r', 'r', 'O',
    'F', 'C', '2', 'c', '6', '3', 'A', 'U', '6', '/',
    '1', 'd', 'u', 'Z', 'i', 'v', 'b', 'x', 'E', 'B',
    'Y', '7', 'P', 'f', 'A', 'o', '/', 'w', 'r', '9',
    'n', '7', 'N', '0', 'N', 'r', '7', 'Z', 'j', 'b',
    'W', 'a', 'Y', 'x', 'z', 's', '1', 'k', 'E', 't',
    '1', 'q', 'C', 'w', 'r', 'u', 'n', 'w', 'w', 'u',
    '6', 'r', 'S', 'P', 'p', 'D', 'A', 'e', 'd', 's',
    'd', 'r', '1', 'K', 'C', 'J', 'w', '4', 'F', '8',
    'e', 'p', 'M', 'o', 'N', 'V', '1', 'y', 'a', 'T',
    '6', 'P', 'z', 'e', 'q', '/', 'C', 'Q', 'k', 'o',
    'a', '7', 'E', 'B', 'b', 'e', '5', 'N', 'K', '+',
    '5', 'B', 'T', 'r', 'z', '/', 'R', '0', 'm', 'J',
    'g', '7', '9', 'Z', '2', 't', 'd', 'x', '9', 'i',
    '1', '1', 'I', 'O', 't', 'A', 'W', 'l', 'E', 'e',
    '3', 'Q', '5', 'O', 'v', '7', '3', 'k', 'I', 'D',
    'j', 'P', '+', 'd', 'A', 'd', 'Z', 'H', 'D', 'V',
    'Z', 'L', 'Q', '5', 'Q', '+', 'S', 'l', 'J', '3',
    'y', 'B', 'i', 'h', 'b', '4', 'V', 'q', 'D', '9',
    'h', 'X', 'p', 'b', '8', 'i', 'P', 'B', 'F', 'Z',
    's', 'E', 'f', 'G', 'R', 'q', 'E', 'b', 'v', 'v',
    'G', '7', 'x', 'E', 'I', 'x', 'Y', 's', 'J', 'W',
    '9', 'm', '2', 'd', 'k', 'B', 'K', '9', 'D', 'T',
    'j', 'R', 'l', '+', 'K', 'E', 'U', 'C', 'g', '0',
    'i', 'L', 'V', '0', 'v', 'z', 'U', 'Y', 'T', 'M',
    't', 'H', 'Z', '3', 'v', '5', 'P', 'Z', 'P', 'P',
    '8', '4', 'N', 'O', 'c', 'b', 'x', 'D', 'm', 'D',
    'c', 'I', 'H', 'G', '9', 'w', '8', 'j', 'P', 'e',
    '2', 'm', 'Q', 'p', 'm', 'X', 'K', '1', 's', 'L',
    '1', 'Q', 'R', 'q', 'A', 'V', 'Z', 'z', 'z', 'D',
    '3', 'y', 'I', 'X', '1', 'H', 'j', 'J', '2', 'p',
    'q', 'w', '+', 'f', '8', 'n', 'T', 'p', 'Q', 'F',
    'b', 'o', 'a', '6', 'I', '6', 'c', 'p', 'L', 'C',
    'I', 'R', 'Y', 'b', 'R', 'X', 'U', 'H', 'l', 'p',
    'I', 'd', 'c', '7', 'O', 'l', 'h', 'Q', 'D', 'p',
    'O', '4', '3', 'T', '0', 'k', 'r', 'U', 'L', 'N',
    'g', 'A', 'z', 'F', 'q', 'x', 'l', 'I', '6', 'Z',
    't', 'V', 'R', 'S', 'X', 'K', 'V', 's', 'g', 'S',
    'Y', 'n', '4', 'j', 'h', '0', 'B', '4', 'E', '9',
    'Q', 'm', 'b', '8', 'i', 'y', 'n', 'S', 'W', 'Y',
    'J', 'T', 'D', '0', 'C', '9', '4', 'a', 'd', 'P',
    'p', 'X', 'd', 'V', '1', '+', 'Y', 'U', 'b', '8',
    'E', 'C', '0', '2', 'r', 'D', 'b', 'h', 'q', '8',
    't', 'I', 'x', 'c', 'v', 'C', '3', 'X', 'H', '/',
    'r', 'D', 't', '6', 'p', 'p', '5', 'D', 'p', '9',
    '7', 'Y', 'd', 'L', 'y', 'f', 'M', '8', 'w', 'k',
    'p', 'i', 'S', 'm', '9', '+', '7', '6', '\0'
};

int test(LIBSSH2_SESSION *session)
{
    int rc;
    size_t len, len_str;
    int type;
    size_t expected_len = 0;
    char *expected_hostkey = NULL;
    const char *hostkey;
    const char *hostkey_str;

    hostkey = libssh2_session_hostkey(session, &len, &type);
    if(!hostkey) {
        print_last_session_error("libssh2_session_hostkey()");
        return 1;
    }

    if(len < 4) {
        print_last_session_error("libssh2_session_hostkey() "
                                 "host key missing length");
        return 1;
    }

    len_str =
        ((uint32_t)((unsigned char)hostkey[0]) << 24) |
        ((uint32_t)((unsigned char)hostkey[1]) << 16) |
        ((uint32_t)((unsigned char)hostkey[2]) << 8)  |
        ((uint32_t)((unsigned char)hostkey[3]));
    hostkey_str = hostkey + 4;

    if(len_str > len - 4) {
        print_last_session_error("libssh2_session_hostkey() "
                                 "host key too short");
        return 1;
    }

    if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-ed25519"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ED25519_HOSTKEY,
                                sizeof(EXPECTED_ED25519_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-mldsa44-ed25519"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_MLDSA44_ED25519_HOSTKEY,
                                sizeof(EXPECTED_MLDSA44_ED25519_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ecdsa-sha2-nistp384"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ECDSA_HOSTKEY,
                                sizeof(EXPECTED_ECDSA_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-rsa"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_RSA_HOSTKEY,
                                sizeof(EXPECTED_RSA_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-ed25519-cert-v01@openssh.com")) {
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
        return 0;
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-mldsa44-ed25519-cert")) {
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
        return 0;
    }
    else {
        fprintf(stderr, "Unexpected type of host key: %d: %.*s\n",
                type, (int)len_str, hostkey_str);
        return 1;
    }

    if(rc) {
        print_last_session_error("ssh2_base64_decode()");
        return 1;
    }

    if(len != expected_len) {
        fprintf(stderr, "Host key does not have the expected length "
                "%lu!=%lu\n", (unsigned long)len, (unsigned long)expected_len);
        SSH2_FREE(session, expected_hostkey);
        return 1;
    }

    if(memcmp(hostkey, expected_hostkey, len)) {
        fprintf(stderr, "Host keys do not match\n");
        SSH2_FREE(session, expected_hostkey);
        return 1;
    }

    SSH2_FREE(session, expected_hostkey);
    return 0;
}
