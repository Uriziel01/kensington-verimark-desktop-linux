/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef VERIMARK_KENSINGTON_SESSION_H
#define VERIMARK_KENSINGTON_SESSION_H

#include "kensington_transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VM_TUDOR_TLS_DATA_COMMAND 0x44u
#define VM_TUDOR_TLS_DATA_PREFIX_SIZE 4u
#define VM_KENSINGTON_OUT_ALIGNMENT 8u

typedef enum
{
  VM_SESSION_FRAME_PLAIN_COMMAND = 0,
  VM_SESSION_FRAME_TLS_HANDSHAKE,
  VM_SESSION_FRAME_TLS_ESTABLISHED,
} VmSessionFrameKind;

typedef enum
{
  VM_PAIRING_MATERIAL_MISSING = 0,
  VM_PAIRING_MATERIAL_SECURE,
  VM_PAIRING_MATERIAL_UNSAFE,
  VM_PAIRING_MATERIAL_INVALID,
} VmPairingMaterialState;

typedef enum
{
  VM_SESSION_ACTION_ESTABLISH = 0,
  VM_SESSION_ACTION_REUSE,
  VM_SESSION_ACTION_PAIRING_REQUIRED,
  VM_SESSION_ACTION_RECOVERY_REQUIRED,
  VM_SESSION_ACTION_REJECT_UNSAFE_STORAGE,
  VM_SESSION_ACTION_REJECT_INVALID_MATERIAL,
} VmSessionAction;

typedef struct
{
  uint8_t  content_type;
  uint8_t  version_major;
  uint8_t  version_minor;
  uint16_t fragment_length;
  size_t   offset;
} VmTlsRecordMetadata;

/*
 * Inspect complete TLS 1.2 records without retaining or exposing their
 * contents. Passing records=NULL and capacity=0 performs validation only.
 */
VmResult vm_tls12_inspect_records (const uint8_t       *data,
                                   size_t               data_length,
                                   VmTlsRecordMetadata *records,
                                   size_t               capacity,
                                   size_t              *record_count);

/*
 * Build, but never submit, a Kensington 0x40/0x16 frame. TLS_HANDSHAKE adds
 * Tudor's 0x44,0,0,0 command prefix. TLS_ESTABLISHED sends the record stream
 * directly. Every mode pads with zeroes to eight bytes and puts the logical
 * length modulo eight in wValue, exactly as observed in the Windows traces.
 */
VmResult vm_session_build_out_frame (VmSessionFrameKind  kind,
                                     const uint8_t      *payload,
                                     size_t              payload_length,
                                     uint8_t            *wire_data,
                                     size_t              wire_capacity,
                                     size_t             *wire_length,
                                     VmControlSetup     *setup);

/* Decide the only safe next action. This function performs no I/O. */
VmResult vm_session_plan (bool                    host_established,
                          bool                    remote_established,
                          VmPairingMaterialState  pairing_state,
                          VmSessionAction        *action);

const char *vm_session_action_name (VmSessionAction action);

#endif
