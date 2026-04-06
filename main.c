#include "sstack_common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char *argv[]) {
    uint64_t pid = 0;
    int json_output = 0;

    // parse arguments
    int i = 1;
    while (i < argc) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 < argc) {
                pid = parse_pid(argv[++i]);
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            json_output = 1;
        } else if (!pid) {
            pid = parse_pid(argv[i]);
        }
        ++i;
    }

    if (!pid) {
        fprintf(stderr, "usage: %s <pid> [--json]\n", argv[0]);
        fprintf(stderr, "       %s --pid <pid> [--json]\n", argv[0]);
        return 1;
    }

#if defined(_WIN32)
    if (!json_output) printf("[*] Windows stack dumper\n");
    platform_stack(pid, json_output);
#elif defined(__APPLE__)
    if (!json_output) printf("[*] macOS stack dumper\n");
    platform_stack(pid, json_output);
#elif defined(__linux__)
    if (!json_output) printf("[*] Linux stack dumper\n");
    platform_stack(pid, json_output);
#else
    fprintf(stderr, "[ERROR] Unsupported platform\n");
    return 1;
#endif
    return 0;
}