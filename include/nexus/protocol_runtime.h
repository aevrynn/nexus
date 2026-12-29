#ifndef NEXUS_PROTOCOL_RUNTIME_H
#define NEXUS_PROTOCOL_RUNTIME_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define NX_RUNTIME_ABI 1u
#define NX_TASK_OK 0
#define NX_TASK_CANCELLED 1
#define NX_TASK_STALE 2
#define NX_TASK_TIMEOUT 3
#define NX_TASK_FAILED 4

typedef struct nx_task_scope nx_task_scope;
typedef struct nx_ip_address {
    uint8_t family; /* 4 or 6, network order, no port */
    uint8_t bytes[16];
} nx_ip_address;

/* Called exactly once for each nonzero task ID. Output is borrowed only
   during this callback and is empty for timers and unsuccessful operations.
   The generation is the one supplied when the task was accepted. */
typedef void (*nx_task_done)(void *user, uint64_t task, uint64_t generation,
                            int status, const nx_ip_address *addresses, size_t count);

typedef struct nx_runtime_v1 {
    uint32_t version, size;
    /* Use only on the owning executor, from lifecycle or completion callbacks.
       A zero ID means rejected (invalid input, stale generation, resource limit
       or stopping). A completion never runs synchronously with submission.
       Bootstrap resolution uses the host local resolver and never follows a
       proxy detour. The host copies the name. timeout_ms must be positive. */
    uint64_t (*resolve)(nx_task_scope *scope, uint64_t generation,
                        const char *name, size_t length, uint32_t timeout_ms,
                        nx_task_done done, void *user);
    /* Zero delay posts work to a later executor turn. */
    uint64_t (*schedule)(nx_task_scope *scope, uint64_t generation,
                         uint32_t delay_ms, nx_task_done done, void *user);
    /* Returns 1 if cancellation was requested, 0 for an unknown or finished
       task. The caller retains user storage until completion. */
    int (*cancel)(nx_task_scope *scope, uint64_t task);
} nx_runtime_v1;

/* One scope per configured identity and active relay worker. Different
   workers may execute concurrently. No lifecycle callbacks during check.
   All callbacks must return promptly without waiting or throwing.
   start opens admission. network_changed invalidates old work before the
   callback accepts new tasks. stop closes admission and requests cancellation.
   drained is the final callback, after all completions and before release.
   The scope is borrowed until drained returns. */
typedef struct nx_lifecycle_v1 {
    uint32_t version, size;
    void (*start)(void *configuration, nx_task_scope *scope, uint64_t generation);
    void (*network_changed)(void *configuration, nx_task_scope *scope, uint64_t generation);
    void (*stop)(void *configuration, nx_task_scope *scope);
    void (*drained)(void *configuration, nx_task_scope *scope);
} nx_lifecycle_v1;

#ifdef __cplusplus
}
#endif
#endif
