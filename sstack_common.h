#ifndef STACK_COMMON_H
#define STACK_COMMON_H

#include <stdint.h>
#include <stdio.h>

uint64_t parse_pid(const char *arg);
FILE *open_dump_file(uint64_t pid, char *out_path, size_t out_len);

void platform_stack(uint64_t pid, int json_output);

#endif