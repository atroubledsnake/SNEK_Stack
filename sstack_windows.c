#include "sstack_common.h"
#include <windows.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

typedef BOOL (WINAPI *PSymInitialize)(HANDLE, PCSTR, BOOL);
typedef BOOL (WINAPI *PSymFromAddr)(HANDLE, DWORD64, PDWORD64, PSYMBOL_INFO);
typedef BOOL (WINAPI *PSymSetOptions)(DWORD);
typedef DWORD64 (WINAPI *PSymLoadModuleExW)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, PVOID, DWORD);
typedef BOOL (WINAPI *PStackWalk64)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
                                      PREAD_PROCESS_MEMORY_ROUTINE64,
                                      PFUNCTION_TABLE_ACCESS_ROUTINE64,
                                      PGET_MODULE_BASE_ROUTINE64,
                                      PTRANSLATE_ADDRESS_ROUTINE64);
typedef BOOL (WINAPI *PIsWow64Process)(HANDLE, PBOOL);

static HMODULE load_dbghelp(void) {
    return LoadLibraryA("dbghelp.dll");
}

static BOOL is_wow64_process(HANDLE process) {
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (!kernel32) return FALSE;
    PIsWow64Process pIsWow64Process = (PIsWow64Process)GetProcAddress(kernel32, "IsWow64Process");
    if (!pIsWow64Process) return FALSE;
    BOOL is_wow64 = FALSE;
    pIsWow64Process(process, &is_wow64);
    return is_wow64;
}

static int init_dbghelp(HMODULE dbghelp, HANDLE process,
    PSymInitialize *symInitialize,
    PSymFromAddr *symFromAddr,
    PSymSetOptions *symSetOptions,
    PStackWalk64 *stackWalk64,
    PFUNCTION_TABLE_ACCESS_ROUTINE64 *functionTableAccess,
    PGET_MODULE_BASE_ROUTINE64 *getModuleBase,
    PSymLoadModuleExW *symLoadModuleExW) {
    *symInitialize = (PSymInitialize)GetProcAddress(dbghelp, "SymInitialize");
    *symFromAddr = (PSymFromAddr)GetProcAddress(dbghelp, "SymFromAddr");
    *symSetOptions = (PSymSetOptions)GetProcAddress(dbghelp, "SymSetOptions");
    *functionTableAccess = (PFUNCTION_TABLE_ACCESS_ROUTINE64)GetProcAddress(dbghelp, "SymFunctionTableAccess64");
    *getModuleBase = (PGET_MODULE_BASE_ROUTINE64)GetProcAddress(dbghelp, "SymGetModuleBase64");
    *stackWalk64 = (PStackWalk64)GetProcAddress(dbghelp, "StackWalk64");
    *symLoadModuleExW = (PSymLoadModuleExW)GetProcAddress(dbghelp, "SymLoadModuleExW");
    if (!*symInitialize || !*symFromAddr || !*symSetOptions || !*functionTableAccess ||
        !*getModuleBase || !*stackWalk64 || !*symLoadModuleExW) {
        return 0;
    }
    (*symSetOptions)(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_AUTO_PUBLICS);
    if (!(*symInitialize)(process, NULL, FALSE)) {
        return 0;
    }
    return 1;
}

static void load_remote_modules(HANDLE process, DWORD pid, PSymLoadModuleExW symLoadModuleExW) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return;
    }

    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snapshot, &me)) {
        do {
            symLoadModuleExW(process,
                             NULL,
                             me.szExePath,
                             NULL,
                             (DWORD64)(uintptr_t)me.modBaseAddr,
                             me.modBaseSize,
                             NULL,
                             0);
        } while (Module32NextW(snapshot, &me));
    }

    CloseHandle(snapshot);
}

// adress & offset
static int find_module_for_address(HANDLE process, DWORD pid, DWORD64 addr, char *out_text, size_t out_len) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    int found = 0;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snapshot, &me)) {
        do {
            DWORD64 base = (DWORD64)(uintptr_t)me.modBaseAddr;
            DWORD64 end = base + me.modBaseSize;
            if (addr >= base && addr < end) {
                char module_name[MAX_PATH];
                wcstombs(module_name, me.szModule, sizeof(module_name) - 1);
                snprintf(out_text, out_len, "%s+0x%llx", module_name, addr - base);
                found = 1;
                break;
            }
        } while (Module32NextW(snapshot, &me));
    }

    CloseHandle(snapshot);
    return found;
}

static void write_thread_stack(FILE *out,
    HANDLE process,
    HANDLE thread,
    DWORD thread_id,
    DWORD pid,
    CONTEXT *context,
    PStackWalk64 stackWalk64,
    PFUNCTION_TABLE_ACCESS_ROUTINE64 functionTableAccess,
    PGET_MODULE_BASE_ROUTINE64 getModuleBase,
    PSymFromAddr symFromAddr,
    int json_output) {
    STACKFRAME64 frame;
    memset(&frame, 0, sizeof(frame));

#if defined(_M_IX86)
    DWORD machine = IMAGE_FILE_MACHINE_I386;
    frame.AddrPC.Offset = context->Eip;
    frame.AddrFrame.Offset = context->Ebp;
    frame.AddrStack.Offset = context->Esp;
#elif defined(_M_X64)
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    frame.AddrPC.Offset = context->Rip;
    frame.AddrFrame.Offset = context->Rbp;
    frame.AddrStack.Offset = context->Rsp;
#elif defined(_M_ARM64)
    DWORD machine = IMAGE_FILE_MACHINE_ARM64;
    frame.AddrPC.Offset = context->Pc;
    frame.AddrFrame.Offset = context->Fp;
    frame.AddrStack.Offset = context->Sp;
#else
    DWORD machine = IMAGE_FILE_MACHINE_UNKNOWN;
    frame.AddrPC.Offset = context->Rip;
    frame.AddrFrame.Offset = context->Rbp;
    frame.AddrStack.Offset = context->Rsp;
#endif
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Mode = AddrModeFlat;

    if (!json_output) {
        fprintf(out, "Thread %lu stack:\n", thread_id);
    }

    int frame_count = 0;
    for (int frame_number = 0; frame_number < 128; ++frame_number) {
        if (!stackWalk64(machine,
                         process,
                         thread,
                         &frame,
                         context,
                         (PREAD_PROCESS_MEMORY_ROUTINE64)ReadProcessMemory,
                         functionTableAccess,
                         getModuleBase,
                         NULL)) {
            break;
        }
        if (frame.AddrPC.Offset == 0) {
            break;
        }
        
        DWORD64 displacement = 0;
        char symbol_buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME * sizeof(char)];
        PSYMBOL_INFO symbol = (PSYMBOL_INFO)symbol_buffer;
        symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
        symbol->MaxNameLen = MAX_SYM_NAME;
        
        if (json_output) {
            if (frame_number > 0) fprintf(out, ",");
            fprintf(out, "\n    {\"address\": \"0x%016llX\"",
                    (unsigned long long)frame.AddrPC.Offset);
            if (symFromAddr(process, frame.AddrPC.Offset, &displacement, symbol)) {
                fprintf(out, ", \"symbol\": \"%s\", \"displacement\": %llu",
                        symbol->Name,
                        (unsigned long long)displacement);
            } else {
                // what fucking module does this address belong to
                char module_info[256];
                if (find_module_for_address(process, pid, frame.AddrPC.Offset, module_info, sizeof(module_info))) {
                    fprintf(out, ", \"symbol\": \"%s\"", module_info);
                }
            }
            fprintf(out, "}");
        } else {
            if (symFromAddr(process, frame.AddrPC.Offset, &displacement, symbol)) {
                fprintf(out, "  #%02d 0x%016llX %s + 0x%llX\n",
                        frame_number,
                        (unsigned long long)frame.AddrPC.Offset,
                        symbol->Name,
                        (unsigned long long)displacement);
            } else {
                // what fucking module does this address belong to 2
                char module_info[256];
                if (find_module_for_address(process, pid, frame.AddrPC.Offset, module_info, sizeof(module_info))) {
                    fprintf(out, "  #%02d 0x%016llX %s\n",
                            frame_number,
                            (unsigned long long)frame.AddrPC.Offset,
                            module_info);
                } else {
                    fprintf(out, "  #%02d 0x%016llX\n",
                            frame_number,
                            (unsigned long long)frame.AddrPC.Offset);
                }
            }
        }
        ++frame_count;
    }
    
    if (json_output) {
        fprintf(out, "\n  ]");
    } else {
        fprintf(out, "\n");
    }
}

void platform_stack(uint64_t pid, int json_output) {
    FILE *out;
    char output_path[128];
    
    if (json_output) {
        out = stdout;
        fprintf(out, "{\n");
        fprintf(out, "  \"pid\": %" PRIu64 ",\n", pid);
        fprintf(out, "  \"threads\": [\n");
    } else {
        out = open_dump_file(pid, output_path, sizeof(output_path));
        if (!out) {
            fprintf(stderr, "[ERROR] Cannot write dump file\n");
            return;
        }
        fprintf(out, "Stack dump for PID %" PRIu64 "\n\n", pid);
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)pid);
    if (!process) {
        fprintf(stderr, "[ERROR] OpenProcess failed (%lu)\n", GetLastError());
        if (!json_output) {
            fclose(out);
        }
        return;
    }

    BOOL is_wow64 = is_wow64_process(process);
    if (!json_output && is_wow64) {
        fprintf(out, "[*] Target is 32-bit (WoW64) process on 64-bit OS\n\n");
    }

    HMODULE dbghelp = load_dbghelp();
    if (!dbghelp) {
        fprintf(stderr, "[ERROR] Could not load dbghelp.dll\n");
        if (!json_output) {
            fclose(out);
        }
        CloseHandle(process);
        return;
    }

    PSymInitialize symInitialize;
    PSymFromAddr symFromAddr;
    PSymSetOptions symSetOptions;
    PStackWalk64 stackWalk64;
    PFUNCTION_TABLE_ACCESS_ROUTINE64 functionTableAccess;
    PGET_MODULE_BASE_ROUTINE64 getModuleBase;
    PSymLoadModuleExW symLoadModuleExW;

    if (!init_dbghelp(dbghelp,
                     process,
                     &symInitialize,
                     &symFromAddr,
                     &symSetOptions,
                     &stackWalk64,
                     &functionTableAccess,
                     &getModuleBase,
                     &symLoadModuleExW)) {
        fprintf(stderr, "[ERROR] dbghelp initialization failed\n");
        FreeLibrary(dbghelp);
        if (!json_output) {
            fclose(out);
        }
        CloseHandle(process);
        return;
    }

    load_remote_modules(process, (DWORD)pid, symLoadModuleExW);
    if (!json_output) {
        fprintf(out, "Stack dump for PID %" PRIu64 "\n\n", pid);
    }

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[ERROR] Failed to create thread snapshot\n");
        FreeLibrary(dbghelp);
        if (!json_output) {
            fclose(out);
        }
        CloseHandle(process);
        return;
    }

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (!Thread32First(snapshot, &te)) {
        fprintf(stderr, "[ERROR] Thread32First failed\n");
        CloseHandle(snapshot);
        FreeLibrary(dbghelp);
        if (!json_output) {
            fclose(out);
        }
        CloseHandle(process);
        return;
    }

    int thread_count = 0;
    int first_thread = 1;
    do {
        if (te.th32OwnerProcessID != (DWORD)pid) {
            continue;
        }
        
        HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                   FALSE,
                                   te.th32ThreadID);
        if (!thread) {
            if (json_output) {
                if (!first_thread) fprintf(out, ",");
                fprintf(out, "\n  {\n    \"thread_id\": %lu,\n    \"error\": \"OpenThread failed (%lu)\"\n  }",
                        te.th32ThreadID,
                        GetLastError());
                first_thread = 0;
            } else {
                fprintf(out, "Thread %lu: OpenThread failed (%lu)\n\n",
                        te.th32ThreadID,
                        GetLastError());
            }
            continue;
        }

        DWORD suspend_count = SuspendThread(thread);
        if (suspend_count == (DWORD)-1) {
            if (json_output) {
                if (!first_thread) fprintf(out, ",");
                fprintf(out, "\n  {\n    \"thread_id\": %lu,\n    \"error\": \"SuspendThread failed (%lu)\"\n  }",
                        te.th32ThreadID,
                        GetLastError());
                first_thread = 0;
            } else {
                fprintf(out, "Thread %lu: SuspendThread failed (%lu)\n\n",
                        te.th32ThreadID,
                        GetLastError());
            }
            CloseHandle(thread);
            continue;
        }

        CONTEXT context;
        memset(&context, 0, sizeof(context));
        context.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(thread, &context)) {
            if (json_output) {
                if (!first_thread) fprintf(out, ",");
                fprintf(out, "\n  {\n    \"thread_id\": %lu,\n    \"frames\": [", te.th32ThreadID);
                first_thread = 0;
            } else {
                if (thread_count > 0) fprintf(out, "\n");
            }
            
            write_thread_stack(out,
                               process,
                               thread,
                               te.th32ThreadID,
                               (DWORD)pid,
                               &context,
                               stackWalk64,
                               functionTableAccess,
                               getModuleBase,
                               symFromAddr,
                               json_output);
            
            if (json_output) {
                fprintf(out, "\n  }");
            }
        } else {
            if (json_output) {
                if (!first_thread) fprintf(out, ",");
                fprintf(out, "\n  {\n    \"thread_id\": %lu,\n    \"error\": \"GetThreadContext failed (%lu)\"\n  }",
                        te.th32ThreadID,
                        GetLastError());
                first_thread = 0;
            } else {
                fprintf(out, "Thread %lu: GetThreadContext failed (%lu)\n\n",
                        te.th32ThreadID,
                        GetLastError());
            }
        }
        ResumeThread(thread);
        CloseHandle(thread);
        ++thread_count;
    } while (Thread32Next(snapshot, &te));

    if (json_output) {
        fprintf(out, "\n  ],\n");
        fprintf(out, "  \"thread_count\": %d,\n", thread_count);
        fprintf(out, "  \"is_wow64\": %s\n", is_wow64 ? "true" : "false");
        fprintf(out, "}\n");
    } else {
        fprintf(out, "Found %d threads\n", thread_count);
    }
    
    CloseHandle(snapshot);
    FreeLibrary(dbghelp);
    CloseHandle(process);
    if (!json_output) {
        fclose(out);
        printf("[*] Dump written to %s\n", output_path);
    }
}