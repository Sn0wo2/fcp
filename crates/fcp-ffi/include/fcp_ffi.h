#ifndef FCP_FFI_H
#define FCP_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

enum fcp_ffi_status
#if __STDC_VERSION__ >= 202311L
  : int32_t
#endif // __STDC_VERSION__ >= 202311L
 {
  FCP_FFI_STATUS_OK = 0,
  FCP_FFI_STATUS_INVALID_ARGUMENT = 1,
  FCP_FFI_STATUS_INVALID_HANDLE = 2,
  FCP_FFI_STATUS_TRANSPORT_ERROR = 3,
  FCP_FFI_STATUS_INTERNAL_ERROR = 4,
};
#if __STDC_VERSION__ >= 202311L
typedef enum fcp_ffi_status fcp_ffi_status;
#else
typedef int32_t fcp_ffi_status;
#endif // __STDC_VERSION__ >= 202311L

enum fcp_ffi_state
#if __STDC_VERSION__ >= 202311L
  : int32_t
#endif // __STDC_VERSION__ >= 202311L
 {
  FCP_FFI_STATE_UNKNOWN = -1,
  FCP_FFI_STATE_STOPPED = 0,
  FCP_FFI_STATE_RUNNING = 1,
  FCP_FFI_STATE_FAILED = 2,
};
#if __STDC_VERSION__ >= 202311L
typedef enum fcp_ffi_state fcp_ffi_state;
#else
typedef int32_t fcp_ffi_state;
#endif // __STDC_VERSION__ >= 202311L

typedef uint64_t fcp_ffi_handle;

uint32_t fcp_ffi_abi_version(void);

const char *fcp_ffi_version(void);

const char *fcp_ffi_last_error(void);

fcp_ffi_status fcp_ffi_start(const uint8_t *config_json,
                             uintptr_t config_json_len,
                             fcp_ffi_handle *out_handle);

fcp_ffi_state fcp_ffi_transport_state(fcp_ffi_handle handle);

fcp_ffi_status fcp_ffi_stop(fcp_ffi_handle handle);

fcp_ffi_status fcp_ffi_error(fcp_ffi_handle handle, const char **out_error);

#endif  /* FCP_FFI_H */
