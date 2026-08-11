/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "kensington_transport.h"

#include <limits.h>
#include <string.h>

typedef struct
{
  uint16_t value;
  uint16_t length;
} ObservedShape;

static const ObservedShape observed_command_out[] = {
  { 0x0000, 616 },
  { 0x0001, 8 },
  { 0x0001, 24 },
  { 0x0002, 48 },
  { 0x0002, 56 },
  { 0x0002, 72 },
  { 0x0002, 160 },
  { 0x0004, 88 },
  { 0x0006, 32 },
  { 0x0006, 40 },
  { 0x0006, 48 },
  { 0x0007, 32 },
};

static const ObservedShape observed_response_in[] = {
  { 0x0000, 38 },
  { 0x0000, 68 },
  { 0x0000, 71 },
  { 0x0000, 103 },
  { 0x0000, 109 },
  { 0x0000, 121 },
  { 0x0000, 135 },
  { 0x0000, 137 },
  { 0x0000, 153 },
  { 0x0000, 185 },
  { 0x0000, 208 },
  { 0x0000, 256 },
  { 0x0000, 459 },
  { 0x0000, 1671 },
  { 0x8000, 4096 },
};

static bool
shape_is_observed (const ObservedShape *shapes,
                   size_t               shape_count,
                   uint16_t             value,
                   size_t               length)
{
  size_t index;

  if (length > UINT16_MAX)
    return false;

  for (index = 0; index < shape_count; index++)
    if (shapes[index].value == value && shapes[index].length == length)
      return true;

  return false;
}

bool
vm_operation_is_state_changing (VmOperation operation)
{
  switch (operation)
    {
    case VM_OP_PAIR:
    case VM_OP_UNPAIR:
    case VM_OP_PROVISION:
    case VM_OP_MEMORY_WRITE:
    case VM_OP_STORAGE_WRITE:
    case VM_OP_STORAGE_FORMAT:
    case VM_OP_DATABASE_WRITE:
    case VM_OP_DATABASE_DELETE:
    case VM_OP_DATABASE_CLEANUP:
    case VM_OP_DATABASE_FORMAT:
    case VM_OP_ENROLL:
    case VM_OP_DELETE_TEMPLATE:
    case VM_OP_RESET:
    case VM_OP_FIRMWARE:
    case VM_OP_TAKE_OWNERSHIP:
    case VM_OP_SENSOR_CONFIGURATION:
      return true;
    default:
      return false;
    }
}

static bool
operation_is_capture_only (VmOperation operation)
{
  switch (operation)
    {
    case VM_OP_CAPTURE_COMMAND_OUT:
    case VM_OP_CAPTURE_RESPONSE_IN:
    case VM_OP_CAPTURE_BYTE_STATUS_IN:
    case VM_OP_CAPTURE_SIGNAL_OUT:
    case VM_OP_CAPTURE_ACK_OUT:
      return true;
    default:
      return false;
    }
}

static VmResult
build_transfer (VmTransport *transport,
                VmOperation  operation,
                uint16_t     w_value,
                size_t       length,
                unsigned     timeout_ms,
                VmTransfer  *transfer)
{
  if (!transport || !transfer || timeout_ms == 0 || length > UINT16_MAX)
    return VM_ERR_INVALID_ARGUMENT;

  if (vm_operation_is_state_changing (operation))
    return VM_ERR_POLICY;

  if (transport->mode == VM_MODE_LIVE_READ_ONLY && operation_is_capture_only (operation))
    return VM_ERR_POLICY;

  memset (transfer, 0, sizeof (*transfer));
  transfer->operation = operation;
  transfer->physical_interface = transport->physical_interface;
  transfer->requested_length = length;
  transfer->timeout_ms = timeout_ms;

  switch (operation)
    {
    case VM_OP_REMOTE_TLS_STATUS:
      if (w_value != 0 || length != 2)
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_IN;
      transfer->endpoint = 0x80;
      transfer->setup = (VmControlSetup) { 0xc0, 0x14, 0, 0, 2 };
      break;

    case VM_OP_CAPTURE_COMMAND_OUT:
      if (!shape_is_observed (observed_command_out,
                              sizeof (observed_command_out) / sizeof (observed_command_out[0]),
                              w_value, length))
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_OUT;
      transfer->endpoint = 0x00;
      transfer->setup = (VmControlSetup) { 0x40, 0x16, w_value, 0, (uint16_t) length };
      break;

    case VM_OP_CAPTURE_RESPONSE_IN:
      if (!shape_is_observed (observed_response_in,
                              sizeof (observed_response_in) / sizeof (observed_response_in[0]),
                              w_value, length))
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_IN;
      transfer->endpoint = 0x80;
      transfer->allow_short = true;
      transfer->setup = (VmControlSetup) { 0xc0, 0x17, w_value, 0, (uint16_t) length };
      break;

    case VM_OP_CAPTURE_BYTE_STATUS_IN:
      if (w_value != 0 || length != 1)
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_IN;
      transfer->endpoint = 0x80;
      transfer->setup = (VmControlSetup) { 0xc0, 0x1a, 0, 0, 1 };
      break;

    case VM_OP_CAPTURE_SIGNAL_OUT:
      if ((w_value != 0 && w_value != 1) || length != 0)
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_OUT;
      transfer->endpoint = 0x00;
      transfer->setup = (VmControlSetup) { 0x40, 0x19, w_value, 0, 0 };
      break;

    case VM_OP_CAPTURE_ACK_OUT:
      if (w_value != 0 || length != 0)
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_CONTROL;
      transfer->direction = VM_DIRECTION_OUT;
      transfer->endpoint = 0x00;
      transfer->setup = (VmControlSetup) { 0x40, 0x1b, 0, 0, 0 };
      break;

    case VM_OP_EVENT_READ:
      if (w_value != 0 || length != VM_EVENT_SIZE)
        return VM_ERR_POLICY;
      transfer->kind = VM_TRANSFER_INTERRUPT;
      transfer->direction = VM_DIRECTION_IN;
      transfer->endpoint = VM_EVENT_ENDPOINT;
      break;

    default:
      return VM_ERR_INVALID_ARGUMENT;
    }

  return VM_OK;
}

static void
log_result (VmTransport      *transport,
            const VmTransfer *transfer,
            VmResult          result,
            size_t            actual_length)
{
  VmLogRecord record;

  if (!transport->io.log)
    return;

  memset (&record, 0, sizeof (record));
  record.operation = transfer->operation;
  record.result = result;
  record.physical_interface = transfer->physical_interface;
  record.endpoint = transfer->endpoint;
  record.requested_length = transfer->requested_length;
  record.actual_length = actual_length;
  if (transfer->kind == VM_TRANSFER_CONTROL)
    {
      record.bm_request_type = transfer->setup.bm_request_type;
      record.b_request = transfer->setup.b_request;
      record.w_value = transfer->setup.w_value;
      record.w_index = transfer->setup.w_index;
    }
  transport->io.log (transport->io_context, &record);
}

VmResult
vm_transport_init (VmTransport    *transport,
                   VmTransportMode mode,
                   uint8_t         physical_interface,
                   VmIo            io,
                   void           *io_context)
{
  if (!transport || !io.submit)
    return VM_ERR_INVALID_ARGUMENT;
  if (mode != VM_MODE_OFFLINE_REPLAY && mode != VM_MODE_LIVE_READ_ONLY)
    return VM_ERR_INVALID_ARGUMENT;
  if (physical_interface != VM_BIOMETRIC_INTERFACE)
    return VM_ERR_POLICY;

  memset (transport, 0, sizeof (*transport));
  transport->mode = mode;
  transport->physical_interface = physical_interface;
  transport->io = io;
  transport->io_context = io_context;
  transport->connected = true;
  return VM_OK;
}

void
vm_transport_cancel (VmTransport *transport)
{
  if (transport)
    transport->cancelled = true;
}

void
vm_transport_clear_cancel (VmTransport *transport)
{
  if (transport)
    transport->cancelled = false;
}

VmResult
vm_transport_execute (VmTransport *transport,
                      VmOperation  operation,
                      uint16_t     w_value,
                      uint8_t     *buffer,
                      size_t       buffer_size,
                      size_t      *actual_length,
                      unsigned     timeout_ms)
{
  VmTransfer transfer;
  VmResult result;
  size_t actual = 0;
  const uint8_t *out_data = NULL;
  uint8_t *in_data = NULL;
  size_t in_capacity = 0;

  if (!transport || !actual_length)
    return VM_ERR_INVALID_ARGUMENT;
  *actual_length = 0;

  if (!transport->connected)
    return VM_ERR_DISCONNECTED;
  if (transport->cancelled)
    return VM_ERR_CANCELLED;
  if (buffer_size > 0 && !buffer)
    return VM_ERR_INVALID_ARGUMENT;

  result = build_transfer (transport, operation, w_value, buffer_size,
                           timeout_ms, &transfer);
  if (result != VM_OK)
    return result;

  if (transfer.direction == VM_DIRECTION_OUT)
    out_data = buffer;
  else
    {
      in_data = buffer;
      in_capacity = buffer_size;
    }

  result = transport->io.submit (transport->io_context, &transfer, out_data,
                                 in_data, in_capacity, &actual);
  if (result == VM_ERR_DISCONNECTED)
    transport->connected = false;

  if (result == VM_OK)
    {
      if (actual > transfer.requested_length)
        result = VM_ERR_PROTOCOL;
      else if (transfer.direction == VM_DIRECTION_OUT && actual != transfer.requested_length)
        result = VM_ERR_SHORT_PACKET;
      else if (transfer.direction == VM_DIRECTION_IN &&
               ((!transfer.allow_short && actual != transfer.requested_length) ||
                (transfer.allow_short && actual == 0)))
        result = VM_ERR_SHORT_PACKET;
    }

  *actual_length = actual;
  log_result (transport, &transfer, result, actual);
  return result;
}

void
vm_control_setup_serialize (const VmControlSetup *setup, uint8_t output[8])
{
  if (!setup || !output)
    return;

  output[0] = setup->bm_request_type;
  output[1] = setup->b_request;
  output[2] = (uint8_t) (setup->w_value & 0xff);
  output[3] = (uint8_t) (setup->w_value >> 8);
  output[4] = (uint8_t) (setup->w_index & 0xff);
  output[5] = (uint8_t) (setup->w_index >> 8);
  output[6] = (uint8_t) (setup->w_length & 0xff);
  output[7] = (uint8_t) (setup->w_length >> 8);
}

const char *
vm_operation_name (VmOperation operation)
{
  switch (operation)
    {
    case VM_OP_REMOTE_TLS_STATUS: return "remote-tls-status";
    case VM_OP_CAPTURE_COMMAND_OUT: return "capture-command-out";
    case VM_OP_CAPTURE_RESPONSE_IN: return "capture-response-in";
    case VM_OP_CAPTURE_BYTE_STATUS_IN: return "capture-byte-status-in";
    case VM_OP_CAPTURE_SIGNAL_OUT: return "capture-signal-out";
    case VM_OP_CAPTURE_ACK_OUT: return "capture-ack-out";
    case VM_OP_EVENT_READ: return "event-read";
    case VM_OP_PAIR: return "pair";
    case VM_OP_UNPAIR: return "unpair";
    case VM_OP_PROVISION: return "provision";
    case VM_OP_MEMORY_WRITE: return "memory-write";
    case VM_OP_STORAGE_WRITE: return "storage-write";
    case VM_OP_STORAGE_FORMAT: return "storage-format";
    case VM_OP_DATABASE_WRITE: return "database-write";
    case VM_OP_DATABASE_DELETE: return "database-delete";
    case VM_OP_DATABASE_CLEANUP: return "database-cleanup";
    case VM_OP_DATABASE_FORMAT: return "database-format";
    case VM_OP_ENROLL: return "enroll";
    case VM_OP_DELETE_TEMPLATE: return "delete-template";
    case VM_OP_RESET: return "reset";
    case VM_OP_FIRMWARE: return "firmware";
    case VM_OP_TAKE_OWNERSHIP: return "take-ownership";
    case VM_OP_SENSOR_CONFIGURATION: return "sensor-configuration";
    default: return "unknown-operation";
    }
}

const char *
vm_result_name (VmResult result)
{
  switch (result)
    {
    case VM_OK: return "ok";
    case VM_ERR_INVALID_ARGUMENT: return "invalid-argument";
    case VM_ERR_POLICY: return "blocked-by-policy";
    case VM_ERR_SHORT_PACKET: return "short-packet";
    case VM_ERR_PROTOCOL: return "protocol-error";
    case VM_ERR_STALL: return "stall";
    case VM_ERR_TIMEOUT: return "timeout";
    case VM_ERR_CANCELLED: return "cancelled";
    case VM_ERR_DISCONNECTED: return "disconnected";
    case VM_ERR_IO: return "io-error";
    case VM_ERR_REPLAY_MISMATCH: return "replay-mismatch";
    case VM_ERR_BUFFER_TOO_SMALL: return "buffer-too-small";
    case VM_ERR_PAIRING_REQUIRED: return "pairing-required";
    case VM_ERR_RECOVERY_REQUIRED: return "recovery-required";
    case VM_ERR_INSECURE_STORAGE: return "insecure-storage";
    default: return "unknown-result";
    }
}
