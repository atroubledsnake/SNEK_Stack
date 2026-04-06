// This file is for macOS only. IntelliSense errors on Windows are expected since its not the fucking os it was supposed to be on
// Tbh with ya'll haven't tested this one too extensively either so if there are any errors open a issue ig. Why? I'm broke and I cannot afford a mac and I was too lazy to switch between my mac vm and pc since I have it on a separate laptop.
#include "sstack_common.h"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/thread_act.h>
#include <pthread.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_remote_memory(task_t task, uint64_t address, void *buffer, size_t size) {
    mach_vm_size_t out_size = 0;
    return mach_vm_read_overwrite(task, (mach_vm_address_t)address, size,
                                  (mach_vm_address_t)buffer, &out_size) == KERN_SUCCESS && out_size == size;
}

static void write_frame_chain(FILE *out, task_t task, uint64_t fp, uint64_t pc, int json_output) {
    int frame = 0;
    for (frame = 0; frame < 64 && fp > 0x1000; ++frame) {
        if (json_output) {
            if (frame > 0) fprintf(out, ",");
            fprintf(out, "\n    {\"address\": \"0x%016llx\"", (unsigned long long)pc);
        } else {
            fprintf(out, "  #%02d 0x%016llx", frame, (unsigned long long)pc);
        }
        
        Dl_info info;
        if (dladdr((void*)(uintptr_t)pc, &info) && info.dli_sname) {
            if (json_output) {
                fprintf(out, ", \"symbol\": \"%s\"", info.dli_sname);
            } else {
                fprintf(out, " %s", info.dli_sname);
            }
        }
        
        if (json_output) {
            fprintf(out, "}");
        } else {
            fprintf(out, "\n");
        }
        
        uint64_t next_fp = 0;
        uint64_t ret = 0;
        if (!read_remote_memory(task, fp, &next_fp, sizeof(next_fp))) {
            break;
        }
        if (!read_remote_memory(task, fp + sizeof(uint64_t), &ret, sizeof(ret))) {
            break;
        }
        if (ret == 0 || next_fp <= fp) {
            break;
        }
        pc = ret;
        fp = next_fp;
    }
}

void platform_stack(uint64_t pid, int json_output) {
    char name[128];
    FILE *out;
    
    if (json_output) {
        out = stdout;
        fprintf(out, "{\n");
        fprintf(out, "  \"pid\": %" PRIu64 ",\n", pid);
        fprintf(out, "  \"threads\": [");
    } else {
        out = open_dump_file(pid, name, sizeof(name));
        if (!out) {
            fprintf(stderr, "[ERROR] Cannot write dump file\n");
            return;
        }
        fprintf(out, "Stack dump for PID %" PRIu64 "\n\n", pid);
    }

    task_t task;
    if (task_for_pid(mach_task_self(), (pid_t)pid, &task) != KERN_SUCCESS) {
        fprintf(stderr, "[ERROR] task_for_pid failed\n");
        fclose(out);
        return;
    }

    thread_act_array_t threads;
    mach_msg_type_number_t thread_count;
    if (task_threads(task, &threads, &thread_count) != KERN_SUCCESS) {
        fprintf(stderr, "[ERROR] task_threads failed\n");
        fclose(out);
        return;
    }

    for (mach_msg_type_number_t i = 0; i < thread_count; ++i) {
        if (json_output) {
            if (i > 0) fprintf(out, ",");
            fprintf(out, "\n  {\n    \"thread_id\": %u,\n    \"frames\": [", threads[i]);
        } else {
            fprintf(out, "Thread %u:\n", threads[i]);
        }

#if defined(__x86_64__)
        x86_thread_state64_t state;
        mach_msg_type_number_t count = x86_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], x86_THREAD_STATE64, (thread_state_t)&state, &count) == KERN_SUCCESS) {
            if (!json_output) {
                fprintf(out, "  RIP=0x%016llx RSP=0x%016llx RBP=0x%016llx\n",
                        (unsigned long long)state.__rip,
                        (unsigned long long)state.__rsp,
                        (unsigned long long)state.__rbp);
            }
            write_frame_chain(out, task, state.__rbp, state.__rip, json_output);
        }
#elif defined(__aarch64__)
        arm_thread_state64_t state;
        mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], ARM_THREAD_STATE64, (thread_state_t)&state, &count) == KERN_SUCCESS) {
            if (!json_output) {
                fprintf(out, "  PC=0x%016llx SP=0x%016llx FP=0x%016llx\n",
                        (unsigned long long)state.__pc,
                        (unsigned long long)state.__sp,
                        (unsigned long long)state.__fp);
            }
            write_frame_chain(out, task, state.__fp, state.__pc, json_output);
        }
#else
        if (!json_output) {
            fprintf(out, "  unsupported macOS architecture\n");
        }
#endif
        if (json_output) {
            fprintf(out, "\n    ]\n  }");
        } else {
            fprintf(out, "\n");
        }
        mach_port_deallocate(mach_task_self(), threads[i]);
    }

    vm_deallocate(mach_task_self(), (vm_address_t)threads, thread_count * sizeof(thread_t));
    
    if (json_output) {
        fprintf(out, "\n  ],\n");
        fprintf(out, "  \"thread_count\": %u\n", thread_count);
        fprintf(out, "}\n");
    } else {
        fclose(out);
        printf("[*] Dump written to %s\n", name);
    }
}