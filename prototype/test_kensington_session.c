/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "kensington_session.h"

#include <stdio.h>
#include <string.h>

#define ARRAY_LEN(array) (sizeof (array) / sizeof ((array)[0]))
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

static bool
test_tls_record_inspection (void)
{
  const uint8_t records[] = {
    22, 3, 3, 0, 3, 1, 0, 0,
    20, 3, 3, 0, 1, 1,
    22, 3, 3, 0, 2, 0xaa, 0xbb,
  };
  const uint8_t truncated[] = { 23, 3, 3, 0, 3, 0xaa };
  const uint8_t wrong_version[] = { 23, 3, 1, 0, 1, 0xaa };
  VmTlsRecordMetadata metadata[3];
  size_t count;

  CHECK (vm_tls12_inspect_records (records, sizeof (records), metadata,
                                   ARRAY_LEN (metadata), &count) == VM_OK);
  CHECK (count == 3);
  CHECK (metadata[0].content_type == 22);
  CHECK (metadata[0].fragment_length == 3);
  CHECK (metadata[1].content_type == 20);
  CHECK (metadata[1].offset == 8);
  CHECK (metadata[2].offset == 14);

  CHECK (vm_tls12_inspect_records (records, sizeof (records), metadata, 2,
                                   &count) == VM_ERR_BUFFER_TOO_SMALL);
  CHECK (count == 3);
  CHECK (vm_tls12_inspect_records (truncated, sizeof (truncated), NULL, 0,
                                   &count) == VM_ERR_PROTOCOL);
  CHECK (vm_tls12_inspect_records (wrong_version, sizeof (wrong_version),
                                   NULL, 0, &count) == VM_ERR_PROTOCOL);
  return true;
}

static bool
test_plain_command_framing (void)
{
  const uint8_t command[] = { 0x01 };
  const uint8_t expected[8] = { 0x01, 0, 0, 0, 0, 0, 0, 0 };
  uint8_t wire[8];
  VmControlSetup setup;
  size_t wire_length;

  CHECK (vm_session_build_out_frame (VM_SESSION_FRAME_PLAIN_COMMAND,
                                     command, sizeof (command), wire,
                                     sizeof (wire), &wire_length,
                                     &setup) == VM_OK);
  CHECK (wire_length == 8);
  CHECK (memcmp (wire, expected, sizeof (expected)) == 0);
  CHECK (setup.bm_request_type == 0x40);
  CHECK (setup.b_request == 0x16);
  CHECK (setup.w_value == 1);
  CHECK (setup.w_index == 0);
  CHECK (setup.w_length == 8);
  return true;
}

static bool
test_handshake_framing (void)
{
  uint8_t record[80] = { 22, 3, 3, 0, 75 };
  uint8_t wire[88];
  VmControlSetup setup;
  size_t wire_length;

  CHECK (vm_session_build_out_frame (VM_SESSION_FRAME_TLS_HANDSHAKE,
                                     record, sizeof (record), wire,
                                     sizeof (wire), &wire_length,
                                     &setup) == VM_OK);
  CHECK (wire_length == 88);
  CHECK (setup.w_value == 4);
  CHECK (setup.w_length == 88);
  CHECK (wire[0] == VM_TUDOR_TLS_DATA_COMMAND);
  CHECK (wire[1] == 0 && wire[2] == 0 && wire[3] == 0);
  CHECK (memcmp (wire + 4, record, sizeof (record)) == 0);
  CHECK (wire[84] == 0 && wire[85] == 0 && wire[86] == 0 && wire[87] == 0);
  return true;
}

static bool
test_established_framing (void)
{
  uint8_t record[30] = { 23, 3, 3, 0, 25 };
  uint8_t wire[32];
  VmControlSetup setup;
  size_t wire_length;

  CHECK (vm_session_build_out_frame (VM_SESSION_FRAME_TLS_ESTABLISHED,
                                     record, sizeof (record), wire,
                                     sizeof (wire), &wire_length,
                                     &setup) == VM_OK);
  CHECK (wire_length == 32);
  CHECK (setup.w_value == 6);
  CHECK (setup.w_length == 32);
  CHECK (memcmp (wire, record, sizeof (record)) == 0);
  CHECK (wire[30] == 0 && wire[31] == 0);

  CHECK (vm_session_build_out_frame (VM_SESSION_FRAME_TLS_ESTABLISHED,
                                     record, sizeof (record), wire, 31,
                                     &wire_length,
                                     &setup) == VM_ERR_BUFFER_TOO_SMALL);
  record[1] = 2;
  CHECK (vm_session_build_out_frame (VM_SESSION_FRAME_TLS_ESTABLISHED,
                                     record, sizeof (record), wire,
                                     sizeof (wire), &wire_length,
                                     &setup) == VM_ERR_PROTOCOL);
  return true;
}

static bool
test_session_policy (void)
{
  VmSessionAction action;

  CHECK (vm_session_plan (false, false, VM_PAIRING_MATERIAL_SECURE,
                          &action) == VM_OK);
  CHECK (action == VM_SESSION_ACTION_ESTABLISH);
  CHECK (vm_session_plan (true, true, VM_PAIRING_MATERIAL_MISSING,
                          &action) == VM_OK);
  CHECK (action == VM_SESSION_ACTION_REUSE);

  CHECK (vm_session_plan (false, false, VM_PAIRING_MATERIAL_MISSING,
                          &action) == VM_ERR_PAIRING_REQUIRED);
  CHECK (action == VM_SESSION_ACTION_PAIRING_REQUIRED);
  CHECK (vm_session_plan (false, false, VM_PAIRING_MATERIAL_UNSAFE,
                          &action) == VM_ERR_INSECURE_STORAGE);
  CHECK (action == VM_SESSION_ACTION_REJECT_UNSAFE_STORAGE);
  CHECK (vm_session_plan (false, false, VM_PAIRING_MATERIAL_INVALID,
                          &action) == VM_ERR_PROTOCOL);
  CHECK (action == VM_SESSION_ACTION_REJECT_INVALID_MATERIAL);

  CHECK (vm_session_plan (false, true, VM_PAIRING_MATERIAL_SECURE,
                          &action) == VM_ERR_RECOVERY_REQUIRED);
  CHECK (action == VM_SESSION_ACTION_RECOVERY_REQUIRED);
  CHECK (vm_session_plan (true, false, VM_PAIRING_MATERIAL_SECURE,
                          &action) == VM_ERR_RECOVERY_REQUIRED);
  CHECK (action == VM_SESSION_ACTION_RECOVERY_REQUIRED);
  return true;
}

int
main (void)
{
  if (!test_tls_record_inspection () ||
      !test_plain_command_framing () ||
      !test_handshake_framing () ||
      !test_established_framing () ||
      !test_session_policy ())
    return 1;

  puts ("all Kensington session tests passed");
  return 0;
}
