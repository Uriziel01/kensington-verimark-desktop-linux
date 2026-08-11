/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef VERIMARK_KENSINGTON_TRANSPORT_H
#define VERIMARK_KENSINGTON_TRANSPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VM_VENDOR_ID 0x047du
#define VM_PRODUCT_ID 0x00f2u
#define VM_HID_INTERFACE 0u
#define VM_BIOMETRIC_INTERFACE 1u
#define VM_EVENT_ENDPOINT 0x83u
#define VM_EVENT_SIZE 7u

typedef enum
{
  VM_MODE_OFFLINE_REPLAY = 0,
  VM_MODE_LIVE_READ_ONLY,
} VmTransportMode;

typedef enum
{
  VM_OP_REMOTE_TLS_STATUS = 0,
  VM_OP_CAPTURE_COMMAND_OUT,
  VM_OP_CAPTURE_RESPONSE_IN,
  VM_OP_CAPTURE_BYTE_STATUS_IN,
  VM_OP_CAPTURE_SIGNAL_OUT,
  VM_OP_CAPTURE_ACK_OUT,
  VM_OP_EVENT_READ,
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
} VmOperation;

typedef enum
{
  VM_OK = 0,
  VM_ERR_INVALID_ARGUMENT,
  VM_ERR_POLICY,
  VM_ERR_SHORT_PACKET,
  VM_ERR_PROTOCOL,
  VM_ERR_STALL,
  VM_ERR_TIMEOUT,
  VM_ERR_CANCELLED,
  VM_ERR_DISCONNECTED,
  VM_ERR_IO,
  VM_ERR_REPLAY_MISMATCH,
  VM_ERR_BUFFER_TOO_SMALL,
  VM_ERR_PAIRING_REQUIRED,
  VM_ERR_RECOVERY_REQUIRED,
  VM_ERR_INSECURE_STORAGE,
} VmResult;

typedef enum
{
  VM_TRANSFER_CONTROL = 0,
  VM_TRANSFER_INTERRUPT,
} VmTransferKind;

typedef enum
{
  VM_DIRECTION_OUT = 0,
  VM_DIRECTION_IN,
} VmDirection;

typedef struct
{
  uint8_t  bm_request_type;
  uint8_t  b_request;
  uint16_t w_value;
  uint16_t w_index;
  uint16_t w_length;
} VmControlSetup;

typedef struct
{
  VmOperation    operation;
  VmTransferKind kind;
  VmDirection    direction;
  uint8_t        physical_interface;
  uint8_t        endpoint;
  VmControlSetup setup;
  size_t         requested_length;
  unsigned       timeout_ms;
  bool           allow_short;
} VmTransfer;

/* Deliberately contains metadata only: no payload pointer or payload bytes. */
typedef struct
{
  VmOperation operation;
  VmResult    result;
  uint8_t     physical_interface;
  uint8_t     endpoint;
  uint8_t     bm_request_type;
  uint8_t     b_request;
  uint16_t    w_value;
  uint16_t    w_index;
  size_t      requested_length;
  size_t      actual_length;
} VmLogRecord;

typedef VmResult (*VmSubmitFunc) (void             *context,
                                  const VmTransfer *transfer,
                                  const uint8_t    *out_data,
                                  uint8_t          *in_data,
                                  size_t            in_capacity,
                                  size_t           *actual_length);

typedef void (*VmLogFunc) (void *context, const VmLogRecord *record);

typedef struct
{
  VmSubmitFunc submit;
  VmLogFunc    log;
} VmIo;

typedef struct
{
  VmTransportMode mode;
  uint8_t         physical_interface;
  VmIo            io;
  void           *io_context;
  bool            connected;
  bool            cancelled;
} VmTransport;

VmResult vm_transport_init (VmTransport    *transport,
                            VmTransportMode mode,
                            uint8_t         physical_interface,
                            VmIo            io,
                            void           *io_context);

void vm_transport_cancel (VmTransport *transport);
void vm_transport_clear_cancel (VmTransport *transport);

VmResult vm_transport_execute (VmTransport *transport,
                               VmOperation  operation,
                               uint16_t     w_value,
                               uint8_t     *buffer,
                               size_t       buffer_size,
                               size_t      *actual_length,
                               unsigned     timeout_ms);

void vm_control_setup_serialize (const VmControlSetup *setup, uint8_t output[8]);

bool vm_operation_is_state_changing (VmOperation operation);
const char *vm_operation_name (VmOperation operation);
const char *vm_result_name (VmResult result);

#endif
