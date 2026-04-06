#include "sstack_common.h"
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include <stdlib.h>

#if defined(_WIN32)
#define SAFE_LOCALTIME(dest, timeptr) localtime_s(dest, timeptr)
#else
#define SAFE_LOCALTIME(dest, timeptr) localtime_r(timeptr, dest)
#endif

uint64_t parse_pid(const char *arg) {
    char *end;
    uint64_t pid = strtoull(arg, &end, 10);
    return (*arg && *end == '\0') ? pid : 0;
}

FILE *open_dump_file(uint64_t pid, char *out_path, size_t out_len) {
    char path[128];
    time_t now = time(NULL);
    struct tm tm_info;
    SAFE_LOCALTIME(&tm_info, &now);
    snprintf(path, sizeof(path), "stack_%" PRIu64 "_%04d%02d%02d_%02d%02d%02d.txt",
             pid,
             tm_info.tm_year + 1900,
             tm_info.tm_mon + 1,
             tm_info.tm_mday,
             tm_info.tm_hour,
             tm_info.tm_min,
             tm_info.tm_sec);
    if (out_path && out_len > 0) {
        strncpy(out_path, path, out_len - 1);
        out_path[out_len - 1] = '\0';
    }
    return fopen(path, "w");
}