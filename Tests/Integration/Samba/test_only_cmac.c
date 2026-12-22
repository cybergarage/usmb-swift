/* SPDX-License-Identifier: Apache-2.0 */
/* Isolated fixture helper, not built or linked into the USMB package. */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* stdin: key[16], expected tag[16], big-endian length[4], message[length].
 * Exit 0 = verified, 1 = mismatch, 2 = helper error. No output on any path. */
int main(void)
{
    unsigned char key[16] = {0}, tag[16] = {0}, expected[16] = {0}, count[4];
    unsigned char *message = NULL;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *ctx = NULL;
    char cipher[] = "AES-128-CBC";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0),
        OSSL_PARAM_construct_end()
    };
    size_t length = 0, result = 0;
    int status = 2;

    if (fread(key, 1, sizeof(key), stdin) != sizeof(key) ||
        fread(expected, 1, sizeof(expected), stdin) != sizeof(expected) ||
        fread(count, 1, sizeof(count), stdin) != sizeof(count))
        goto done;
    length = ((uint32_t)count[0] << 24) | ((uint32_t)count[1] << 16) |
             ((uint32_t)count[2] << 8) | count[3];
    if (length < 64 || length > 1048576)
        goto done;
    message = malloc(length);
    if (message == NULL || fread(message, 1, length, stdin) != length || fgetc(stdin) != EOF)
        goto done;
    mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
    if (mac == NULL)
        goto done;
    ctx = EVP_MAC_CTX_new(mac);
    if (ctx == NULL || EVP_MAC_init(ctx, key, sizeof(key), params) != 1 ||
        EVP_MAC_update(ctx, message, length) != 1 ||
        EVP_MAC_final(ctx, tag, &result, sizeof(tag)) != 1 || result != sizeof(tag))
        goto done;
    status = CRYPTO_memcmp(tag, expected, sizeof(tag)) == 0 ? 0 : 1;

done:
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(tag, sizeof(tag));
    OPENSSL_cleanse(expected, sizeof(expected));
    if (message != NULL) {
        OPENSSL_cleanse(message, length);
        free(message);
    }
    return status;
}
