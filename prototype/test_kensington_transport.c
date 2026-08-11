/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "kensington_transport.h"

#include <stdio.h>
#include <stdlib.h>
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

typedef struct
{
  char     name[32];
  char     kind[16];
  unsigned a;
  unsigned b;
  unsigned c;
  unsigned d;
  size_t   requested_length;
  size_t   actual_length;
} FixtureStep;

typedef struct
{
  const FixtureStep *steps;
  size_t             step_count;
  size_t             next_step;
  unsigned           submit_count;
  unsigned           log_count;
  VmTransfer         last_transfer;
  VmLogRecord        last_log;
} ReplayContext;

typedef struct
{
  VmResult   result;
  size_t     actual_length;
  unsigned   submit_count;
  unsigned   log_count;
  VmLogRecord last_log;
} FaultContext;

static size_t
load_fixture (const char *path, FixtureStep *steps, size_t capacity)
{
  FILE *stream;
  char line[256];
  size_t count = 0;

  stream = fopen (path, "r");
  if (!stream)
    return 0;

  while (fgets (line, sizeof (line), stream))
    {
      FixtureStep step;
      int parsed;

      if (line[0] == '#' || line[0] == '\n')
        continue;
      memset (&step, 0, sizeof (step));
      parsed = sscanf (line, "%31s %15s %x %x %x %x %zu %zu",
                       step.name, step.kind, &step.a, &step.b, &step.c, &step.d,
                       &step.requested_length, &step.actual_length);
      if (parsed != 8 || count == capacity)
        {
          fclose (stream);
          return 0;
        }
      steps[count++] = step;
    }

  fclose (stream);
  return count;
}

static VmResult
replay_submit (void             *context,
               const VmTransfer *transfer,
               const uint8_t    *out_data,
               uint8_t          *in_data,
               size_t            in_capacity,
               size_t           *actual_length)
{
  ReplayContext *replay = context;
  const FixtureStep *step;
  size_t index;

  replay->submit_count++;
  replay->last_transfer = *transfer;
  if (replay->next_step >= replay->step_count)
    return VM_ERR_REPLAY_MISMATCH;
  step = &replay->steps[replay->next_step];

  if (step->requested_length != transfer->requested_length)
    return VM_ERR_REPLAY_MISMATCH;
  if (strcmp (step->kind, "control") == 0)
    {
      if (transfer->kind != VM_TRANSFER_CONTROL ||
          step->a != transfer->setup.bm_request_type ||
          step->b != transfer->setup.b_request ||
          step->c != transfer->setup.w_value ||
          step->d != transfer->setup.w_index)
        return VM_ERR_REPLAY_MISMATCH;
    }
  else if (strcmp (step->kind, "interrupt") == 0)
    {
      if (transfer->kind != VM_TRANSFER_INTERRUPT || step->a != transfer->endpoint)
        return VM_ERR_REPLAY_MISMATCH;
    }
  else
    return VM_ERR_REPLAY_MISMATCH;

  if (transfer->direction == VM_DIRECTION_OUT && transfer->requested_length && !out_data)
    return VM_ERR_REPLAY_MISMATCH;
  if (transfer->direction == VM_DIRECTION_IN)
    {
      if (!in_data || in_capacity < step->actual_length)
        return VM_ERR_REPLAY_MISMATCH;
      for (index = 0; index < step->actual_length; index++)
        in_data[index] = (uint8_t) (0x20u + replay->next_step + index);
    }

  *actual_length = step->actual_length;
  replay->next_step++;
  return VM_OK;
}

static void
replay_log (void *context, const VmLogRecord *record)
{
  ReplayContext *replay = context;
  replay->last_log = *record;
  replay->log_count++;
}

static VmResult
fault_submit (void             *context,
              const VmTransfer *transfer,
              const uint8_t    *out_data,
              uint8_t          *in_data,
              size_t            in_capacity,
              size_t           *actual_length)
{
  FaultContext *fault = context;
  size_t index;

  (void) out_data;
  fault->submit_count++;
  *actual_length = fault->actual_length;
  if (fault->result == VM_OK && transfer->direction == VM_DIRECTION_IN)
    {
      if (!in_data || in_capacity < fault->actual_length)
        return VM_ERR_REPLAY_MISMATCH;
      for (index = 0; index < fault->actual_length; index++)
        in_data[index] = 0;
    }
  return fault->result;
}

static void
fault_log (void *context, const VmLogRecord *record)
{
  FaultContext *fault = context;
  fault->last_log = *record;
  fault->log_count++;
}

static bool
test_setup_serialization (void)
{
  const VmControlSetup status = { 0xc0, 0x14, 0, 0, 2 };
  const VmControlSetup command = { 0x40, 0x16, 2, 0, 72 };
  const VmControlSetup response = { 0xc0, 0x17, 0, 0, 1671 };
  const uint8_t expected_status[8] = { 0xc0, 0x14, 0, 0, 0, 0, 2, 0 };
  const uint8_t expected_command[8] = { 0x40, 0x16, 2, 0, 0, 0, 72, 0 };
  const uint8_t expected_response[8] = { 0xc0, 0x17, 0, 0, 0, 0, 0x87, 0x06 };
  uint8_t serialized[8];

  vm_control_setup_serialize (&status, serialized);
  CHECK (memcmp (serialized, expected_status, sizeof (serialized)) == 0);
  vm_control_setup_serialize (&command, serialized);
  CHECK (memcmp (serialized, expected_command, sizeof (serialized)) == 0);
  vm_control_setup_serialize (&response, serialized);
  CHECK (memcmp (serialized, expected_response, sizeof (serialized)) == 0);
  return true;
}

static bool
test_redacted_replay (const char *fixture_path)
{
  FixtureStep steps[8];
  ReplayContext replay;
  VmTransport transport;
  VmIo io = { replay_submit, replay_log };
  uint8_t response[1671];
  uint8_t chunk_1[72] = { 0 };
  uint8_t chunk_2[160] = { 0 };
  uint8_t event[VM_EVENT_SIZE];
  uint8_t status[2];
  size_t actual;

  memset (&replay, 0, sizeof (replay));
  replay.step_count = load_fixture (fixture_path, steps, ARRAY_LEN (steps));
  replay.steps = steps;
  CHECK (replay.step_count == 6);
  CHECK (vm_transport_init (&transport, VM_MODE_OFFLINE_REPLAY,
                            VM_BIOMETRIC_INTERFACE, io, &replay) == VM_OK);

  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_RESPONSE_IN, 0,
                               response, sizeof (response), &actual, 2000) == VM_OK);
  CHECK (actual == 206);
  CHECK (response[0] == 0x20);
  CHECK (replay.last_log.actual_length == 206);
  CHECK (replay.last_log.physical_interface == VM_BIOMETRIC_INTERFACE);

  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_RESPONSE_IN, 0,
                               response, sizeof (response), &actual, 2000) == VM_OK);
  CHECK (actual == 31);
  CHECK (response[0] == 0x21);

  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_COMMAND_OUT, 2,
                               chunk_1, sizeof (chunk_1), &actual, 2000) == VM_OK);
  CHECK (actual == sizeof (chunk_1));
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_COMMAND_OUT, 2,
                               chunk_2, sizeof (chunk_2), &actual, 2000) == VM_OK);
  CHECK (actual == sizeof (chunk_2));

  CHECK (vm_transport_execute (&transport, VM_OP_EVENT_READ, 0,
                               event, sizeof (event), &actual, 60000) == VM_OK);
  CHECK (actual == VM_EVENT_SIZE);
  CHECK (event[0] == 0x24);
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_OK);
  CHECK (actual == sizeof (status));
  CHECK (status[0] == 0x25);
  CHECK (replay.next_step == replay.step_count);
  CHECK (replay.submit_count == replay.step_count);
  CHECK (replay.log_count == replay.step_count);
  return true;
}

static bool
test_policy_boundaries (void)
{
  FaultContext fault = { VM_OK, 0, 0, 0, { 0 } };
  VmTransport transport;
  VmIo io = { fault_submit, fault_log };
  VmOperation blocked[] = {
    VM_OP_PAIR,
    VM_OP_UNPAIR,
    VM_OP_PROVISION,
    VM_OP_MEMORY_WRITE,
    VM_OP_STORAGE_WRITE,
    VM_OP_STORAGE_FORMAT,
    VM_OP_DATABASE_WRITE,
    VM_OP_DATABASE_DELETE,
    VM_OP_DATABASE_CLEANUP,
    VM_OP_DATABASE_FORMAT,
    VM_OP_ENROLL,
    VM_OP_DELETE_TEMPLATE,
    VM_OP_RESET,
    VM_OP_FIRMWARE,
    VM_OP_TAKE_OWNERSHIP,
    VM_OP_SENSOR_CONFIGURATION,
  };
  uint8_t data[72] = { 0 };
  uint8_t status[2];
  size_t actual;
  size_t index;

  CHECK (vm_transport_init (&transport, VM_MODE_OFFLINE_REPLAY,
                            VM_HID_INTERFACE, io, &fault) == VM_ERR_POLICY);
  CHECK (vm_transport_init (&transport, VM_MODE_LIVE_READ_ONLY,
                            VM_BIOMETRIC_INTERFACE, io, &fault) == VM_OK);

  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_COMMAND_OUT, 2,
                               data, sizeof (data), &actual, 2000) == VM_ERR_POLICY);
  CHECK (fault.submit_count == 0);
  for (index = 0; index < ARRAY_LEN (blocked); index++)
    {
      CHECK (vm_operation_is_state_changing (blocked[index]));
      CHECK (vm_transport_execute (&transport, blocked[index], 0, NULL, 0,
                                   &actual, 2000) == VM_ERR_POLICY);
    }
  CHECK (fault.submit_count == 0);

  fault.actual_length = sizeof (status);
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_OK);
  CHECK (actual == sizeof (status));
  CHECK (fault.submit_count == 1);
  CHECK (fault.last_log.bm_request_type == 0xc0);
  CHECK (fault.last_log.b_request == 0x14);

  CHECK (vm_transport_init (&transport, VM_MODE_OFFLINE_REPLAY,
                            VM_BIOMETRIC_INTERFACE, io, &fault) == VM_OK);
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_COMMAND_OUT, 2,
                               data, 9, &actual, 2000) == VM_ERR_POLICY);
  return true;
}

static bool
test_capture_allowlist_coverage (void)
{
  static const struct
  {
    uint16_t value;
    size_t length;
  } command_shapes[] = {
    { 0x0000, 616 }, { 0x0001, 8 },   { 0x0001, 24 },
    { 0x0002, 48 },  { 0x0002, 56 },  { 0x0002, 72 },
    { 0x0002, 160 }, { 0x0004, 88 },  { 0x0006, 32 },
    { 0x0006, 40 },  { 0x0006, 48 },  { 0x0007, 32 },
  };
  static const struct
  {
    uint16_t value;
    size_t length;
  } response_shapes[] = {
    { 0x0000, 38 },   { 0x0000, 68 },   { 0x0000, 71 },
    { 0x0000, 103 },  { 0x0000, 109 },  { 0x0000, 121 },
    { 0x0000, 135 },  { 0x0000, 137 },  { 0x0000, 153 },
    { 0x0000, 185 },  { 0x0000, 208 },  { 0x0000, 256 },
    { 0x0000, 459 },  { 0x0000, 1671 }, { 0x8000, 4096 },
  };
  FaultContext fault = { VM_OK, 0, 0, 0, { 0 } };
  VmTransport transport;
  VmIo io = { fault_submit, fault_log };
  uint8_t buffer[4096] = { 0 };
  size_t actual;
  size_t index;

  CHECK (vm_transport_init (&transport, VM_MODE_OFFLINE_REPLAY,
                            VM_BIOMETRIC_INTERFACE, io, &fault) == VM_OK);
  for (index = 0; index < ARRAY_LEN (command_shapes); index++)
    {
      fault.actual_length = command_shapes[index].length;
      CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_COMMAND_OUT,
                                   command_shapes[index].value, buffer,
                                   command_shapes[index].length, &actual, 2000) == VM_OK);
      CHECK (actual == command_shapes[index].length);
    }
  for (index = 0; index < ARRAY_LEN (response_shapes); index++)
    {
      fault.actual_length = response_shapes[index].length;
      CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_RESPONSE_IN,
                                   response_shapes[index].value, buffer,
                                   response_shapes[index].length, &actual, 2000) == VM_OK);
      CHECK (actual == response_shapes[index].length);
    }

  fault.actual_length = 1;
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_BYTE_STATUS_IN, 0,
                               buffer, 1, &actual, 2000) == VM_OK);
  fault.actual_length = 0;
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_SIGNAL_OUT, 0,
                               NULL, 0, &actual, 2000) == VM_OK);
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_SIGNAL_OUT, 1,
                               NULL, 0, &actual, 2000) == VM_OK);
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_ACK_OUT, 0,
                               NULL, 0, &actual, 2000) == VM_OK);

  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_RESPONSE_IN, 0x8000,
                               buffer, 1671, &actual, 2000) == VM_ERR_POLICY);
  CHECK (vm_transport_execute (&transport, VM_OP_CAPTURE_SIGNAL_OUT, 2,
                               NULL, 0, &actual, 2000) == VM_ERR_POLICY);
  return true;
}

static bool
test_short_packets_and_failures (void)
{
  FaultContext fault = { VM_OK, 1, 0, 0, { 0 } };
  VmTransport transport;
  VmIo io = { fault_submit, fault_log };
  uint8_t status[2];
  size_t actual;

  CHECK (vm_transport_init (&transport, VM_MODE_OFFLINE_REPLAY,
                            VM_BIOMETRIC_INTERFACE, io, &fault) == VM_OK);
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_SHORT_PACKET);
  CHECK (actual == 1);

  fault.result = VM_ERR_STALL;
  fault.actual_length = 0;
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_STALL);
  fault.result = VM_ERR_TIMEOUT;
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_TIMEOUT);

  vm_transport_cancel (&transport);
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_CANCELLED);
  vm_transport_clear_cancel (&transport);

  fault.result = VM_ERR_CANCELLED;
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_CANCELLED);

  fault.result = VM_ERR_DISCONNECTED;
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_DISCONNECTED);
  CHECK (!transport.connected);
  CHECK (vm_transport_execute (&transport, VM_OP_REMOTE_TLS_STATUS, 0,
                               status, sizeof (status), &actual, 2000) == VM_ERR_DISCONNECTED);
  CHECK (fault.log_count == 5);
  return true;
}

int
main (int argc, char **argv)
{
  if (argc != 2)
    {
      fprintf (stderr, "usage: %s REDACTED_FIXTURE\n", argv[0]);
      return 2;
    }

  if (!test_setup_serialization () ||
      !test_redacted_replay (argv[1]) ||
      !test_policy_boundaries () ||
      !test_capture_allowlist_coverage () ||
      !test_short_packets_and_failures ())
    return 1;

  puts ("all Kensington transport tests passed");
  return 0;
}
