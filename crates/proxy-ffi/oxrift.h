#ifndef OXRIFT_H
#define OXRIFT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* One host per process. Make control calls on a worker thread. */
int32_t oxrift_init(void);
char *oxrift_request(const uint8_t *json, size_t len);
void oxrift_free(char *response);
int32_t oxrift_destroy(void);

/* Optional. Register before start. Callbacks run on core threads and must not
 * re-enter the API. Retain them until replaced or oxrift_destroy returns. */
typedef int32_t (*oxrift_protect_fn)(int32_t fd);
typedef int32_t (*oxrift_owner_fn)(const char *source, const char *destination,
                                   int32_t protocol, uint8_t *package, size_t capacity);
int32_t oxrift_hooks(oxrift_protect_fn protect, oxrift_owner_fn owner);

/* -1 selects packet I/O. Unix also accepts a nonblocking TUN descriptor.
 * The host owns its original descriptor and may close it after this call. */
int32_t oxrift_tun(int32_t fd);
int32_t oxrift_packet_write(const uint8_t *data, size_t len);
int32_t oxrift_packet_read(uint8_t *out, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
