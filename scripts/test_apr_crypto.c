/* Exercise the packaged Wheezy OpenSSL driver through APR-util. */
#include <apr_general.h>
#include <apr_crypto.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char message[] = "APR crypto round trip";
    static const unsigned char salt[] = "testsalt";
    apr_pool_t *pool, *operation;
    const apr_crypto_driver_t *driver;
    apr_crypto_t *crypto = NULL;
    apr_crypto_key_t *key = NULL;
    apr_crypto_block_t *block = NULL;
    const unsigned char *iv;
    unsigned char ciphertext[128], plaintext[128], *output;
    apr_size_t first, last, encrypted;
    int i;

    assert(apr_initialize() == APR_SUCCESS);
    assert(apr_pool_create(&pool, NULL) == APR_SUCCESS);
    assert(apr_crypto_init(pool) == APR_SUCCESS);
    assert(apr_crypto_get_driver(&driver, "openssl", NULL, NULL, pool) == APR_SUCCESS);
    assert(apr_crypto_make(&crypto, driver, NULL, pool) == APR_SUCCESS);
    assert(apr_crypto_passphrase(&key, NULL, "test", 4, salt, 8,
           APR_KEY_AES_256, APR_MODE_CBC, 1, 1000, crypto, pool) == APR_SUCCESS);

    assert(apr_crypto_block_encrypt_init(&block, NULL, key, NULL, pool) == APR_ENOIV);
    assert(apr_crypto_block_cleanup(block) == APR_SUCCESS);
    for (i = 0; i < 128; ++i) {
        assert(apr_pool_create(&operation, pool) == APR_SUCCESS);
        iv = NULL;
        assert(apr_crypto_block_encrypt_init(&block, &iv, key, NULL, operation) == APR_SUCCESS);
        first = last = 0;
        output = ciphertext;
        assert(apr_crypto_block_encrypt(&output, &first, (const unsigned char *)message,
               sizeof(message), block) == APR_SUCCESS);
        assert(apr_crypto_block_encrypt_finish(output + first, &last, block) == APR_SUCCESS);
        encrypted = first + last;
        assert(apr_crypto_block_encrypt_finish(output, &last, block) == APR_EINIT);
        assert(apr_crypto_block_cleanup(block) == APR_SUCCESS);
        assert(apr_crypto_block_cleanup(block) == APR_SUCCESS);

        assert(apr_crypto_block_decrypt_init(&block, NULL, NULL, key, operation) == APR_ENOIV);
        assert(apr_crypto_block_decrypt_init(&block, NULL, iv, key, operation) == APR_SUCCESS);
        first = last = 0;
        output = plaintext;
        assert(apr_crypto_block_decrypt(&output, &first, ciphertext, encrypted, block) == APR_SUCCESS);
        assert(apr_crypto_block_decrypt_finish(output + first, &last, block) == APR_SUCCESS);
        assert(first + last == sizeof(message));
        assert(memcmp(plaintext, message, sizeof(message)) == 0);
        assert(apr_crypto_block_decrypt_finish(output, &last, block) == APR_EINIT);
        first = 0;
        assert(apr_crypto_block_decrypt(&output, &first, ciphertext,
               encrypted, block) == APR_EINIT);
        apr_pool_destroy(operation);
    }
    apr_pool_destroy(pool);
    apr_terminate();
    puts("APR AES-256-CBC round trip, missing IV, repeated finish and cleanup, and context reuse passed");
    return 0;
}
