/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "kensington_session.h"

#include <limits.h>
#include <string.h>

static bool
tls_content_type_is_known (uint8_t content_type)
{
  return content_type >= 20 && content_type <= 23;
}

VmResult
vm_tls12_inspect_records (const uint8_t       *data,
                          size_t               data_length,
                          VmTlsRecordMetadata *records,
                          size_t               capacity,
                          size_t              *record_count)
{
  size_t count = 0;
  size_t offset = 0;

  if (!data || data_length == 0 || !record_count || (!records && capacity != 0))
    return VM_ERR_INVALID_ARGUMENT;

  *record_count = 0;
  while (offset < data_length)
    {
      uint16_t fragment_length;
      size_t record_length;

      if (data_length - offset < 5)
        return VM_ERR_PROTOCOL;
      if (!tls_content_type_is_known (data[offset]) ||
          data[offset + 1] != 3 || data[offset + 2] != 3)
        return VM_ERR_PROTOCOL;

      fragment_length = (uint16_t) (((uint16_t) data[offset + 3] << 8) |
                                    data[offset + 4]);
      record_length = (size_t) fragment_length + 5;
      if (record_length > data_length - offset)
        return VM_ERR_PROTOCOL;

      if (records && count < capacity)
        records[count] = (VmTlsRecordMetadata) {
          data[offset], data[offset + 1], data[offset + 2], fragment_length,
          offset
        };
      count++;
      offset += record_length;
    }

  *record_count = count;
  if (records && count > capacity)
    return VM_ERR_BUFFER_TOO_SMALL;
  return VM_OK;
}

VmResult
vm_session_build_out_frame (VmSessionFrameKind  kind,
                            const uint8_t      *payload,
                            size_t              payload_length,
                            uint8_t            *wire_data,
                            size_t              wire_capacity,
                            size_t             *wire_length,
                            VmControlSetup     *setup)
{
  size_t prefix_length = 0;
  size_t logical_length;
  size_t padded_length;
  size_t record_count;
  VmResult result;

  if (!payload || payload_length == 0 || !wire_data || !wire_length || !setup)
    return VM_ERR_INVALID_ARGUMENT;
  if (kind != VM_SESSION_FRAME_PLAIN_COMMAND &&
      kind != VM_SESSION_FRAME_TLS_HANDSHAKE &&
      kind != VM_SESSION_FRAME_TLS_ESTABLISHED)
    return VM_ERR_INVALID_ARGUMENT;

  *wire_length = 0;
  memset (setup, 0, sizeof (*setup));

  if (kind != VM_SESSION_FRAME_PLAIN_COMMAND)
    {
      result = vm_tls12_inspect_records (payload, payload_length, NULL, 0,
                                         &record_count);
      if (result != VM_OK)
        return result;
      if (record_count == 0)
        return VM_ERR_PROTOCOL;
    }
  if (kind == VM_SESSION_FRAME_TLS_HANDSHAKE)
    prefix_length = VM_TUDOR_TLS_DATA_PREFIX_SIZE;

  if (payload_length > SIZE_MAX - prefix_length)
    return VM_ERR_INVALID_ARGUMENT;
  logical_length = payload_length + prefix_length;
  if (logical_length > UINT16_MAX - (VM_KENSINGTON_OUT_ALIGNMENT - 1))
    return VM_ERR_INVALID_ARGUMENT;
  padded_length = (logical_length + VM_KENSINGTON_OUT_ALIGNMENT - 1) &
                  ~(size_t) (VM_KENSINGTON_OUT_ALIGNMENT - 1);
  if (padded_length > UINT16_MAX)
    return VM_ERR_INVALID_ARGUMENT;
  if (wire_capacity < padded_length)
    return VM_ERR_BUFFER_TOO_SMALL;

  memset (wire_data, 0, padded_length);
  if (kind == VM_SESSION_FRAME_TLS_HANDSHAKE)
    {
      wire_data[0] = VM_TUDOR_TLS_DATA_COMMAND;
      memcpy (wire_data + VM_TUDOR_TLS_DATA_PREFIX_SIZE, payload,
              payload_length);
    }
  else
    memcpy (wire_data, payload, payload_length);

  *setup = (VmControlSetup) {
    0x40,
    0x16,
    (uint16_t) (logical_length & (VM_KENSINGTON_OUT_ALIGNMENT - 1)),
    0,
    (uint16_t) padded_length,
  };
  *wire_length = padded_length;
  return VM_OK;
}

VmResult
vm_session_plan (bool                    host_established,
                 bool                    remote_established,
                 VmPairingMaterialState  pairing_state,
                 VmSessionAction        *action)
{
  if (!action || pairing_state < VM_PAIRING_MATERIAL_MISSING ||
      pairing_state > VM_PAIRING_MATERIAL_INVALID)
    return VM_ERR_INVALID_ARGUMENT;

  if (host_established != remote_established)
    {
      *action = VM_SESSION_ACTION_RECOVERY_REQUIRED;
      return VM_ERR_RECOVERY_REQUIRED;
    }
  if (host_established)
    {
      *action = VM_SESSION_ACTION_REUSE;
      return VM_OK;
    }

  switch (pairing_state)
    {
    case VM_PAIRING_MATERIAL_MISSING:
      *action = VM_SESSION_ACTION_PAIRING_REQUIRED;
      return VM_ERR_PAIRING_REQUIRED;
    case VM_PAIRING_MATERIAL_UNSAFE:
      *action = VM_SESSION_ACTION_REJECT_UNSAFE_STORAGE;
      return VM_ERR_INSECURE_STORAGE;
    case VM_PAIRING_MATERIAL_INVALID:
      *action = VM_SESSION_ACTION_REJECT_INVALID_MATERIAL;
      return VM_ERR_PROTOCOL;
    case VM_PAIRING_MATERIAL_SECURE:
      *action = VM_SESSION_ACTION_ESTABLISH;
      return VM_OK;
    default:
      return VM_ERR_INVALID_ARGUMENT;
    }
}

const char *
vm_session_action_name (VmSessionAction action)
{
  switch (action)
    {
    case VM_SESSION_ACTION_ESTABLISH: return "establish";
    case VM_SESSION_ACTION_REUSE: return "reuse";
    case VM_SESSION_ACTION_PAIRING_REQUIRED: return "pairing-required";
    case VM_SESSION_ACTION_RECOVERY_REQUIRED: return "recovery-required";
    case VM_SESSION_ACTION_REJECT_UNSAFE_STORAGE: return "reject-unsafe-storage";
    case VM_SESSION_ACTION_REJECT_INVALID_MATERIAL: return "reject-invalid-material";
    default: return "unknown-session-action";
    }
}
