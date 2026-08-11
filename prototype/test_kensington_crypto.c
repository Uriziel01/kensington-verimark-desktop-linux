/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <openssl/evp.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                               \
  do                                                                              \
    {                                                                             \
      if (!(expr))                                                                \
        {                                                                         \
          fprintf (stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);       \
          return false;                                                           \
        }                                                                         \
    }                                                                             \
  while (0)

/* NIST AES-256-GCM known-answer vector: zero key/IV/plaintext, no AAD. */
static bool
test_aes_256_gcm_known_answer (void)
{
  static const uint8_t key[32] = { 0 };
  static const uint8_t iv[12] = { 0 };
  static const uint8_t plaintext[16] = { 0 };
  static const uint8_t expected_ciphertext[16] = {
    0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
    0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
  };
  static const uint8_t expected_tag[16] = {
    0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
    0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
  };
  EVP_CIPHER_CTX *ctx;
  uint8_t ciphertext[sizeof (plaintext)];
  uint8_t decrypted[sizeof (plaintext)];
  uint8_t tag[sizeof (expected_tag)];
  int length = 0;
  int total = 0;
  bool rejected;

  ctx = EVP_CIPHER_CTX_new ();
  CHECK (ctx != NULL);
  CHECK (EVP_EncryptInit_ex (ctx, EVP_aes_256_gcm (), NULL, NULL, NULL) == 1);
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof (iv), NULL) == 1);
  CHECK (EVP_EncryptInit_ex (ctx, NULL, NULL, key, iv) == 1);
  CHECK (EVP_EncryptUpdate (ctx, ciphertext, &length, plaintext,
                            sizeof (plaintext)) == 1);
  total = length;
  CHECK (EVP_EncryptFinal_ex (ctx, ciphertext + total, &length) == 1);
  total += length;
  CHECK (total == (int) sizeof (ciphertext));
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_GET_TAG, sizeof (tag), tag) == 1);
  CHECK (memcmp (ciphertext, expected_ciphertext, sizeof (ciphertext)) == 0);
  CHECK (memcmp (tag, expected_tag, sizeof (tag)) == 0);
  EVP_CIPHER_CTX_free (ctx);

  ctx = EVP_CIPHER_CTX_new ();
  CHECK (ctx != NULL);
  CHECK (EVP_DecryptInit_ex (ctx, EVP_aes_256_gcm (), NULL, NULL, NULL) == 1);
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof (iv), NULL) == 1);
  CHECK (EVP_DecryptInit_ex (ctx, NULL, NULL, key, iv) == 1);
  CHECK (EVP_DecryptUpdate (ctx, decrypted, &length, ciphertext,
                            sizeof (ciphertext)) == 1);
  total = length;
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, sizeof (tag), tag) == 1);
  CHECK (EVP_DecryptFinal_ex (ctx, decrypted + total, &length) == 1);
  CHECK (memcmp (decrypted, plaintext, sizeof (plaintext)) == 0);
  EVP_CIPHER_CTX_free (ctx);

  tag[0] ^= 1;
  ctx = EVP_CIPHER_CTX_new ();
  CHECK (ctx != NULL);
  CHECK (EVP_DecryptInit_ex (ctx, EVP_aes_256_gcm (), NULL, NULL, NULL) == 1);
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof (iv), NULL) == 1);
  CHECK (EVP_DecryptInit_ex (ctx, NULL, NULL, key, iv) == 1);
  CHECK (EVP_DecryptUpdate (ctx, decrypted, &length, ciphertext,
                            sizeof (ciphertext)) == 1);
  CHECK (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, sizeof (tag), tag) == 1);
  rejected = EVP_DecryptFinal_ex (ctx, decrypted + length, &total) != 1;
  EVP_CIPHER_CTX_free (ctx);
  CHECK (rejected);
  return true;
}

int
main (void)
{
  if (!test_aes_256_gcm_known_answer ())
    return 1;
  puts ("all Kensington crypto vectors passed");
  return 0;
}
