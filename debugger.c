#include <ctype.h>
#include <elf.h>
#include <sys/user.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <stdint.h>
#include <errno.h>
#include <capstone/capstone.h>
#include <capstone/x86.h>

#include <limits.h>
#include "dwarf_vars.h"

typedef struct
{
    unsigned long long address;
    unsigned int size;
    unsigned int id;
    char mnemonic[32];
    char operands[160];
} DecodedInstruction;

typedef struct
{
    unsigned long long address;
    unsigned long long aligned_address;
    long original_word;
    int active;
} TemporaryBreakpoint;

static TemporaryBreakpoint temp_bp = {0};

typedef struct Breakpoint
{
    // Runtime information
    unsigned long long address;
    unsigned long long aligned_address;
    long original_word;

    // Original breakpoint request
    unsigned long long requested_address;
    char *symbol;
    int is_symbol;

    int enabled;
	int installed;
	int temporary;
	unsigned long long hit_count;
    struct Breakpoint *next;

} Breakpoint;

typedef struct
{
    unsigned long long instruction_pointer;
    unsigned long long frame_pointer;
    unsigned long long return_address;
    unsigned long long symbol_address;
    unsigned long long offset;

    int has_symbol;
    char function[256];

} DebugFrame;

static DebugFrame debug_frames[64];
static int debug_frame_count = 0;
static int selected_frame = -1;
static pid_t frames_pid = -1;
static Breakpoint *breakpoints = NULL;

int find_elf_symbol(const char *program,
                    const char *symbol_name,
                    unsigned long long *symbol_address);
int get_load_bias(pid_t pid,
                  unsigned long long *load_bias);
int install_breakpoint(pid_t pid, Breakpoint *bp);
void reinstall_breakpoints(pid_t pid, const char *program);
int get_current_rip(pid_t pid, unsigned long long *rip);

int install_temporary_breakpoint(pid_t pid,
                                 unsigned long long address);

int remove_temporary_breakpoint(pid_t pid);
void show_backtrace(pid_t pid, const char *program);
int find_elf_symbol_by_address(
    const char *program,
    unsigned long long runtime_address,
    unsigned long long load_bias,
    char *name,
    size_t name_size,
    unsigned long long *symbol_runtime,
    unsigned long long *offset);

static int wait_for_process(pid_t pid, int *stop_signal)
{
    int status;

    *stop_signal = 0;

    if (waitpid(pid, &status, 0) == -1) {
        perror("waitpid");
        return 0;
    }

    if (WIFEXITED(status)) {
        printf("MiniGDB: Process exited with status %d\n",
               WEXITSTATUS(status));
        return 0;
    }

    if (WIFSIGNALED(status)) {
        printf("MiniGDB: Process terminated by signal %d\n",
               WTERMSIG(status));
        return 0;
    }

    if (WIFSTOPPED(status)) {
        *stop_signal = WSTOPSIG(status);

        printf("MiniGDB: Process stopped by signal %d\n",
               *stop_signal);
        return 1;
    }

    return 1;
}


pid_t launch_program(const char *program, char *args[])
{
    pid_t pid = fork();

    if (pid == -1) {
        perror("fork");
        return -1;
    }

    if (pid == 0) {

        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
            perror("PTRACE_TRACEME");
            _exit(EXIT_FAILURE);
        }

        execv(program, args);

        perror("execv");
        _exit(EXIT_FAILURE);
    }

    int stop_signal;

    if (!wait_for_process(pid, &stop_signal)) {
        return -1;
    }

    return pid;
}


void show_registers(pid_t pid)
{
    struct user_regs_struct regs;

    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_GETREGS");
        return;
    }

    printf("\n===== CPU REGISTERS =====\n");

    printf("RIP = 0x%llx\n", (unsigned long long)regs.rip);
    printf("RSP = 0x%llx\n", (unsigned long long)regs.rsp);
    printf("RBP = 0x%llx\n", (unsigned long long)regs.rbp);

    printf("RAX = 0x%llx\n", (unsigned long long)regs.rax);
    printf("RBX = 0x%llx\n", (unsigned long long)regs.rbx);
    printf("RCX = 0x%llx\n", (unsigned long long)regs.rcx);
    printf("RDX = 0x%llx\n", (unsigned long long)regs.rdx);
    printf("RSI = 0x%llx\n", (unsigned long long)regs.rsi);
    printf("RDI = 0x%llx\n", (unsigned long long)regs.rdi);

    printf("========================\n");
}



void disassemble_instruction(pid_t pid,
                             unsigned long long address,
                             size_t instruction_count)
{
    unsigned char code[256];

    if (instruction_count == 0 || instruction_count > 30) {
        printf("MiniGDB: Instruction count must be between 1 and 30.\n");
        return;
    }

    size_t bytes_to_read = sizeof(code);

    for (size_t i = 0; i < bytes_to_read; i += sizeof(long)) {

        errno = 0;

        long data = ptrace(
            PTRACE_PEEKDATA,
            pid,
            (void *)(uintptr_t)(address + i),
            NULL
        );

        if (data == -1 && errno != 0) {
            bytes_to_read = i;
            break;
        }

        size_t remaining = bytes_to_read - i;
        size_t bytes = remaining < sizeof(long) ?
                       remaining : sizeof(long);

        memcpy(&code[i], &data, bytes);
    }

    csh handle;

    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        printf("MiniGDB: Capstone initialization failed.\n");
        return;
    }

    cs_insn *insn = NULL;

    size_t count = cs_disasm(
        handle,
        code,
        bytes_to_read,
        address,
        instruction_count,
        &insn
    );

    if (count == 0) {
        printf("MiniGDB: No instructions decoded.\n");
    }

    for (size_t i = 0; i < count; i++) {
        printf("0x%llx:\t%-10s %s\n",
               (unsigned long long)insn[i].address,
               insn[i].mnemonic,
               insn[i].op_str);
    }

    cs_free(insn, count);
    cs_close(&handle);
}


void examine_memory(pid_t pid,
                    unsigned long long address,
                    int count,
                    char format)
{
    if (count <= 0 || count > 256) {
        printf("MiniGDB: Invalid examination count.\n");
        return;
    }

    if (format == 's') {
        char buffer[256];

        for (int i = 0; i < 255; i++) {
            errno = 0;

            long data = ptrace(
                PTRACE_PEEKDATA,
                pid,
                (void *)(uintptr_t)(address + i),
                NULL
            );

            if (data == -1 && errno != 0) {
                perror("PTRACE_PEEKDATA");
                return;
            }

            buffer[i] = (char)(data & 0xFF);

            if (buffer[i] == '\0') {
                break;
            }
        }

        buffer[255] = '\0';
        printf("\"%s\"\n", buffer);
        return;
    }

    int unit_size = (format == 'b') ? 1 :
                    (format == 'w') ? 4 : 8;

    for (int i = 0; i < count; i++) {

        unsigned long long value = 0;

        for (int j = 0; j < unit_size; j++) {

            errno = 0;

            long data = ptrace(
                PTRACE_PEEKDATA,
                pid,
                (void *)(uintptr_t)(address + i * unit_size + j),
                NULL
            );

            if (data == -1 && errno != 0) {
                perror("PTRACE_PEEKDATA");
                return;
            }

            value |= ((unsigned long long)(data & 0xFF))
                     << (j * 8);
        }

        printf("0x%llx: ", address + i * unit_size);

        if (format == 'b')
            printf("0x%02llx\n", value);
        else if (format == 'w')
            printf("0x%08llx\n", value);
        else
            printf("0x%016llx\n", value);
    }
}


void handle_examine_command(pid_t pid, char *argument)
{
    int count = 1;
    char format = 'g';
    unsigned long long address;

    if (argument == NULL || *argument == '\0') {
        printf("Usage: x[/COUNT FORMAT] ADDRESS\n");
        return;
    }

    if (*argument == '/') {
        argument++;

        char *end;
        long parsed_count = strtol(argument, &end, 10);

        if (end != argument) {
            count = (int)parsed_count;
            argument = end;
        }

        if (*argument == 'x' || *argument == 's') {
            if (*argument == 's') {
                format = 's';
            } else {
                argument++;
                if (*argument == 'b' ||
                    *argument == 'w' ||
                    *argument == 'g') {
                    format = *argument;
                }
            }
            argument++;
        }
    }

    while (*argument == ' ')
        argument++;

    char *end;
    address = strtoull(argument, &end, 0);

    if (end == argument || (*end != '\0' && *end != '\n')) {
        printf("Usage: x[/COUNT FORMAT] ADDRESS\n");
        return;
    }

    examine_memory(pid, address, count, format);
}

void handle_disassemble_command(pid_t pid, char *argument)
{
    unsigned long long address;
    int count = 10;

    if (argument == NULL || argument[0] == '\0') {

        if (get_current_rip(pid, &address) == -1)
            return;

    }
    else {

        char *end;

        address = strtoull(argument, &end, 0);

        if (end == argument || (*end != '\0' && *end != ' ')) {
            printf("Usage: disassemble [ADDRESS] [COUNT]\n");
            return;
        }

        while (*end == ' ')
            end++;

        if (*end != '\0') {
            char *count_end;
            long value = strtol(end, &count_end, 10);

            if (count_end == end || *count_end != '\0' ||
                value <= 0 || value > 30) {
                printf("MiniGDB: Invalid instruction count.\n");
                return;
            }

            count = (int)value;
        }
    }

    disassemble_instruction(pid, address, (size_t)count);
}



int decode_instruction(pid_t pid,
                       unsigned long long address,
                       DecodedInstruction *decoded)
{
    unsigned char code[16];

    for (size_t i = 0; i < sizeof(code); i += sizeof(long)) {

        errno = 0;

        long data = ptrace(
            PTRACE_PEEKDATA,
            pid,
            (void *)(uintptr_t)(address + i),
            NULL
        );

        if (data == -1 && errno != 0) {
            perror("PTRACE_PEEKDATA");
            return -1;
        }

        size_t remaining = sizeof(code) - i;
        size_t bytes = remaining < sizeof(long) ?
                       remaining : sizeof(long);

        memcpy(&code[i], &data, bytes);
    }

    csh handle;

    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        printf("MiniGDB: Capstone initialization failed.\n");
        return -1;
    }

    cs_insn *insn = NULL;

    size_t count = cs_disasm(
        handle, code, sizeof(code), address, 1, &insn
    );

    if (count == 0) {
        cs_close(&handle);
        printf("MiniGDB: Instruction decoding failed.\n");
        return -1;
    }

    decoded->address = insn[0].address;
    decoded->size = insn[0].size;
    decoded->id = insn[0].id;

    snprintf(decoded->mnemonic, sizeof(decoded->mnemonic),
             "%s", insn[0].mnemonic);

    snprintf(decoded->operands, sizeof(decoded->operands),
             "%s", insn[0].op_str);

    cs_free(insn, count);
    cs_close(&handle);

    return 0;
}

int get_current_rip(pid_t pid, unsigned long long *rip)
{
    struct user_regs_struct regs;

    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_GETREGS");
        return -1;
    }

    *rip = regs.rip;
    return 0;
}



void nexti_instruction(pid_t pid)
{
    unsigned long long rip;

    if (get_current_rip(pid, &rip) == -1)
        return;

    DecodedInstruction decoded;

    if (decode_instruction(pid, rip, &decoded) == -1)
        return;

    // Normal instruction: execute one instruction
    if (decoded.id != X86_INS_CALL) {

        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
            perror("PTRACE_SINGLESTEP");
            return;
        }

        int stop_signal;

        if (!wait_for_process(pid, &stop_signal))
            return;

        printf("MiniGDB: Executed instruction at 0x%llx\n", rip);
        return;
    }

    // CALL instruction: stop after returning from function
    unsigned long long return_address =
        rip + decoded.size;

    printf("MiniGDB: CALL detected at 0x%llx\n", rip);

    if (install_temporary_breakpoint(pid, return_address) == -1)
        return;

    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) {
        perror("PTRACE_CONT");
        remove_temporary_breakpoint(pid);
        return;
    }

    int stop_signal;

    if (!wait_for_process(pid, &stop_signal)) {
        printf("MiniGDB: Process exited during nexti.\n");
        temp_bp.active = 0;
        return;
    }

    if (stop_signal == SIGTRAP) {

        struct user_regs_struct regs;

        if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
            perror("PTRACE_GETREGS");
            return;
        }

        if (regs.rip == return_address + 1) {

            if (remove_temporary_breakpoint(pid) == -1)
                return;

            regs.rip = return_address;

            if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) == -1) {
                perror("PTRACE_SETREGS");
                return;
            }

            printf("MiniGDB: nexti completed at 0x%llx\n",
                   return_address);
        }
        else {
            remove_temporary_breakpoint(pid);
            printf("MiniGDB: Stopped by another SIGTRAP.\n");
        }
    }
    else {
        remove_temporary_breakpoint(pid);
        printf("MiniGDB: Stopped by signal %d\n", stop_signal);
    }
}

void show_memory(pid_t pid, unsigned long long address)
{
    errno = 0;

    long data = ptrace(PTRACE_PEEKDATA,pid,(void *)(uintptr_t)address,NULL);

    if (data == -1 && errno != 0) {
        perror("PTRACE_PEEKDATA");
        return;
    }

    printf("\n===== MEMORY CONTENT =====\n");
    printf("Address : 0x%llx\n", address);
    printf("Data    : 0x%016lx\n", (unsigned long)data);
    printf("==========================\n");
}

int collect_backtrace(pid_t pid, const char *program)
{
    struct user_regs_struct regs;
    unsigned long long load_bias;

    debug_frame_count = 0;
    selected_frame = -1;

    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_GETREGS");
        return -1;
    }

    if (get_load_bias(pid, &load_bias) == -1) {
        printf("MiniGDB: Cannot determine load bias.\n");
        return -1;
    }

    DebugFrame *current = &debug_frames[0];

    current->instruction_pointer = regs.rip;
    current->frame_pointer = regs.rbp;
    current->return_address = 0;
    current->has_symbol = 0;

    if (find_elf_symbol_by_address(
            program, regs.rip, load_bias,
            current->function, sizeof(current->function),
            &current->symbol_address,
            &current->offset) == 0) {

        current->has_symbol = 1;
    }

    debug_frame_count = 1;

    unsigned long long rbp = regs.rbp;

    while (rbp != 0 && debug_frame_count < 64) {

        if (rbp % sizeof(unsigned long long) != 0)
            break;

        errno = 0;

        long next_rbp = ptrace(
            PTRACE_PEEKDATA,
            pid,
            (void *)(uintptr_t)rbp,
            NULL
        );

        if (next_rbp == -1 && errno != 0)
            break;

        errno = 0;

        long return_address = ptrace(
            PTRACE_PEEKDATA,
            pid,
            (void *)(uintptr_t)(rbp + sizeof(unsigned long long)),
            NULL
        );

        if (return_address == -1 && errno != 0)
            break;

        if (return_address == 0)
            break;

        unsigned long long caller =
            (unsigned long long)return_address;

        unsigned long long previous_rbp =
            (unsigned long long)next_rbp;

        if (previous_rbp <= rbp)
            break;

        if (previous_rbp - rbp > 1024 * 1024)
            break;

        DebugFrame *frame =
            &debug_frames[debug_frame_count];

        frame->instruction_pointer = caller - 1;
        frame->frame_pointer = previous_rbp;
        frame->return_address = caller;
        frame->has_symbol = 0;

        if (find_elf_symbol_by_address(
                program, caller - 1, load_bias,
                frame->function, sizeof(frame->function),
                &frame->symbol_address,
                &frame->offset) == 0) {

            frame->has_symbol = 1;
        }

        debug_frame_count++;

        rbp = previous_rbp;
    }

    frames_pid = pid;
    selected_frame = 0;

    return 0;
}


void show_backtrace(pid_t pid, const char *program)
{
    if (collect_backtrace(pid, program) == -1)
        return;

    printf("\n========== BACKTRACE ==========\n");

    for (int i = 0; i < debug_frame_count; i++) {

        DebugFrame *frame = &debug_frames[i];

        printf("#%d  0x%llx",
               i, frame->instruction_pointer);

        if (frame->has_symbol) {

            printf(" in %s", frame->function);

            if (frame->offset != 0)
                printf("+0x%llx", frame->offset);
        }
        else {
            printf(" (unknown function)");
        }

        printf("\n");
    }

    printf("================================\n");
}

void select_frame(pid_t pid, int number)
{
    if (number < 0 || number >= 64) {
        printf("MiniGDB: Invalid frame number.\n");
        return;
    }

    if (frames_pid != pid || debug_frame_count == 0) {
        printf("MiniGDB: Run 'bt' first to collect stack frames.\n");
        return;
    }

    if (number >= debug_frame_count) {
        printf("MiniGDB: Frame %d does not exist.\n", number);
        return;
    }

    selected_frame = number;

    DebugFrame *frame = &debug_frames[selected_frame];

    printf("Selected frame #%d at 0x%llx",
           selected_frame, frame->instruction_pointer);

    if (frame->has_symbol)
        printf(" in %s", frame->function);

    printf("\n");
}

void show_frame_info(pid_t pid)
{
    if (frames_pid != pid || debug_frame_count == 0 ||
        selected_frame < 0) {
        printf("MiniGDB: No selected frame. Run 'bt' first.\n");
        return;
    }

    DebugFrame *frame = &debug_frames[selected_frame];

    printf("\n========== FRAME INFORMATION ==========\n");

    printf("Frame number       : %d\n", selected_frame);
    printf("Instruction pointer: 0x%llx\n",
           frame->instruction_pointer);

    printf("Frame pointer      : 0x%llx\n",
           frame->frame_pointer);

    if (frame->return_address != 0) {
        printf("Return address     : 0x%llx\n",
               frame->return_address);
    }

    if (frame->has_symbol) {
        printf("Function           : %s\n",
               frame->function);

        printf("Function address   : 0x%llx\n",
               frame->symbol_address);

        printf("Function offset    : +0x%llx\n",
               frame->offset);
    }
    else {
        printf("Function           : Unknown\n");
    }

    printf("Total frames       : %d\n", debug_frame_count);
    printf("========================================\n");
}

void show_stack_info(pid_t pid)
{
    if (frames_pid != pid || debug_frame_count == 0) {
        printf("MiniGDB: Run 'bt' first to collect stack frames.\n");
        return;
    }

    struct user_regs_struct regs;

    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_GETREGS");
        return;
    }

    printf("\n========== STACK INFORMATION ==========\n");

    printf("Current RSP: 0x%llx\n",
           (unsigned long long)regs.rsp);

    printf("Current RBP: 0x%llx\n",
           (unsigned long long)regs.rbp);

    printf("\nFrame chain:\n");

    for (int i = 0; i < debug_frame_count; i++) {

        DebugFrame *frame = &debug_frames[i];

        printf("#%-3d RBP=0x%llx  RIP=0x%llx",
               i,
               frame->frame_pointer,
               frame->instruction_pointer);

        if (frame->has_symbol)
            printf("  %s", frame->function);

        if (i == selected_frame)
            printf("  <-- selected");

        printf("\n");
    }

    printf("========================================\n");
}

void invalidate_frames(void)
{
    debug_frame_count = 0;
    selected_frame = -1;
    frames_pid = -1;
}

int install_breakpoint(pid_t pid, Breakpoint *bp)
{
    unsigned long long address = bp->address;

    unsigned long long aligned =
        address - (address % sizeof(long));

    unsigned int offset = address - aligned;

    errno = 0;

    long original = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)aligned,
        NULL
    );

    if (original == -1 && errno != 0) {
        perror("PTRACE_PEEKDATA");
        return -1;
    }

    unsigned long mask = 0xFFUL << (offset * 8);

    long modified =
        (original & ~(long)mask) |
        ((long)0xCC << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)aligned,
            (void *)(uintptr_t)(unsigned long)modified
        ) == -1) {

        perror("PTRACE_POKEDATA");
        return -1;
    }

    bp->aligned_address = aligned;
    bp->original_word = original;
    bp->installed = 1;

    return 0;
}

int install_temporary_breakpoint(pid_t pid,
                                 unsigned long long address)
{
    unsigned long long aligned =
        address - (address % sizeof(long));

    unsigned int offset = address - aligned;

    errno = 0;

    long original = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)aligned,
        NULL
    );

    if (original == -1 && errno != 0) {
        perror("Temporary PEEKDATA");
        return -1;
    }

    unsigned long mask = 0xFFUL << (offset * 8);

    long modified =
        (original & ~(long)mask) |
        ((long)0xCC << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)aligned,
            (void *)(uintptr_t)(unsigned long)modified
        ) == -1) {
        perror("Temporary POKEDATA");
        return -1;
    }

    temp_bp.address = address;
    temp_bp.aligned_address = aligned;
    temp_bp.original_word = original;
    temp_bp.active = 1;

    return 0;
}

int remove_temporary_breakpoint(pid_t pid)
{
    if (!temp_bp.active)
        return 0;

    unsigned int offset =
        temp_bp.address - temp_bp.aligned_address;

    unsigned long mask = 0xFFUL << (offset * 8);

    errno = 0;

    long current = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)temp_bp.aligned_address,
        NULL
    );

    if (current == -1 && errno != 0) {
        perror("Temporary PEEKDATA");
        return -1;
    }

    unsigned long original_byte =
        ((unsigned long)temp_bp.original_word >> (offset * 8))
        & 0xFFUL;

    long restored =
        (current & ~(long)mask) |
        ((long)original_byte << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)temp_bp.aligned_address,
            (void *)(uintptr_t)(unsigned long)restored
        ) == -1) {
        perror("Temporary POKEDATA");
        return -1;
    }

    temp_bp.active = 0;

    return 0;
}


void set_breakpoint(pid_t pid,
                    unsigned long long address,
                    const char *symbol,int temporary)
{
    // Check for duplicate breakpoint
    Breakpoint *temp = breakpoints;

    while (temp != NULL) {
	 if (temp->address == address)
{
    printf("MiniGDB: Breakpoint already exists at this address.\n");
    return;
}   
	if ((symbol != NULL &&
      temp->is_symbol &&
      strcmp(temp->symbol, symbol) == 0) ||
     (symbol == NULL &&
      !temp->is_symbol &&
      temp->requested_address == address)) {

    printf("MiniGDB: Breakpoint already exists.\n");
    return;
	}
        temp = temp->next;
    }




    // Allocate a new breakpoint node
    Breakpoint *new_bp = malloc(sizeof(Breakpoint));

    if (new_bp == NULL) {
        perror("malloc");
        return;
    }

    // Initialize breakpoint information
	new_bp->address = address;

  /* Runtime values will be populated by install_breakpoint() */	new_bp->aligned_address = 0;
	new_bp->original_word = 0;

	new_bp->requested_address = address;
	if (symbol != NULL) {
        new_bp->symbol = strdup(symbol);
        new_bp->is_symbol = 1;

    if (new_bp->symbol == NULL) {
        perror("strdup");
        free(new_bp);
        return;
    }
}
else {
    new_bp->symbol = NULL;
    new_bp->is_symbol = 0;
}

new_bp->enabled = 1;
new_bp->installed = 0;
new_bp->temporary = temporary;
new_bp->hit_count = 0;
new_bp->next = NULL;

// Install INT3 instruction
if (install_breakpoint(pid, new_bp) == -1) {
    free(new_bp->symbol);
    free(new_bp);
    return;
}

// Insert node into linked list
if (breakpoints == NULL) {
    breakpoints = new_bp;
}
else {
    temp = breakpoints;

    while (temp->next != NULL) {
        temp = temp->next;
    }

    temp->next = new_bp;
}

printf("MiniGDB: %s inserted at 0x%llx\n",
       temporary ? "Temporary breakpoint" : "Breakpoint",
       address);
}


void reinstall_breakpoints(pid_t pid, const char *program)
{
    Breakpoint *temp = breakpoints;

    while (temp != NULL) {

        if (temp->enabled) {

            unsigned long long new_address;

            if (temp->is_symbol) {

                unsigned long long symbol_address;
                unsigned long long load_bias;

                if (find_elf_symbol(
                        program,
                        temp->symbol,
                        &symbol_address) == -1) {
                    temp = temp->next;
                    continue;
                }

                if (get_load_bias(pid, &load_bias) == -1) {
                    temp = temp->next;
                    continue;
                }

                new_address = load_bias + symbol_address;
            }
            else {
                new_address = temp->requested_address;
            }

            temp->address = new_address;

            if (install_breakpoint(pid, temp) == 0) {
                printf("MiniGDB: Breakpoint reinstalled at 0x%llx\n",
                       temp->address);
            }
        }

        temp = temp->next;
    }
}

static int handle_breakpoint(pid_t pid)
{
    struct user_regs_struct regs;

    // Read CPU registers
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_GETREGS");
        return -1;
    }

    // RIP points one byte after INT 3
    if (regs.rip == 0) {
        return 0;
    }

    unsigned long long hit_address = regs.rip - 1;

    // Search for the breakpoint that was hit
    Breakpoint *bp = breakpoints;

    while (bp != NULL) {
	if (bp->address == hit_address && bp->enabled && bp->installed){
            break;
        }

        bp = bp->next;
    }

    if (bp == NULL) {
        return 0;
    }
    bp->hit_count++;

	printf("\nMiniGDB: Breakpoint hit at 0x%llx "
       "(Hit count: %llu)\n",
       bp->address, bp->hit_count);
    unsigned int offset =
        bp->address - bp->aligned_address;

    unsigned long mask = 0xFFUL << (offset * 8);

    // Read the current word
    errno = 0;

    long current = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)bp->aligned_address,
        NULL
    );

    if (current == -1 && errno != 0) {
        perror("PTRACE_PEEKDATA");
        return -1;
    }

    // Extract the original byte from the saved word
    unsigned long original_byte =
        ((unsigned long)bp->original_word >> (offset * 8)) & 0xFFUL;

    // Restore only this breakpoint's byte
    long restored =
        (current & ~(long)mask) |
        ((long)original_byte << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)bp->aligned_address,
            (void *)(uintptr_t)(unsigned long)restored
        ) == -1) {
        perror("Restore original instruction");
        return -1;
    }

    // Move RIP back to the original instruction
    regs.rip = bp->address;

    if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) == -1) {
        perror("PTRACE_SETREGS");
        return -1;
    }
	/* Automatically delete a temporary breakpoint */
if (bp->temporary)
{
    Breakpoint **link = &breakpoints;

    while (*link != NULL && *link != bp)
        link = &(*link)->next;

    if (*link == bp)
        *link = bp->next;

    printf("MiniGDB: Temporary breakpoint hit "
           "and removed at 0x%llx\n", bp->address);

    free(bp->symbol);
    free(bp);

    return 1;
}
    // Execute the original instruction once
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
        perror("PTRACE_SINGLESTEP");
        return -1;
    }

    int stop_signal;

    if (!wait_for_process(pid, &stop_signal)) {
        return 2;
    }

    // Read current word again to preserve neighboring breakpoints
    errno = 0;

    current = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)bp->aligned_address,
        NULL
    );

    if (current == -1 && errno != 0) {
        perror("PTRACE_PEEKDATA");
        return -1;
    }

    // Reinsert INT 3 at this breakpoint only
    long modified =
        (current & ~(long)mask) |
        ((long)0xCC << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)bp->aligned_address,
            (void *)(uintptr_t)(unsigned long)modified
        ) == -1) {
        perror("Reinsert breakpoint");
        return -1;
    }

    printf("MiniGDB: Breakpoint restored at 0x%llx\n",bp->address);

    bp->installed = 1;
    return 1;
}



void show_breakpoints(void)
{
    Breakpoint *temp = breakpoints;

    if (temp == NULL) {
        printf("MiniGDB: No breakpoints set.\n");
        return;
    }

    printf("\n========== BREAKPOINTS ==========\n");
    printf("%-8s %-20s %-25s %-12s %-10s\n",
       "Number", "Address", "Status", "Type", "Hits");
    int count = 1;

    while (temp != NULL) {

        const char *status;

        if (!temp->enabled) {
            status = "Disabled";
        }
        else if (temp->installed) {
            status = "Enabled (Installed)";
        }
        else {
            status = "Enabled (Not installed)";
        }
	printf("%-8d 0x%-18llx %-25s %-12s %-10llu\n",
       count,
       temp->address,
       status,
       temp->temporary ? "Temporary" : "Permanent",
       temp->hit_count);
        temp = temp->next;
        count++;
    }

    printf("=================================\n");
}


void delete_breakpoint(pid_t pid, int number)
{
    if (number <= 0) {
        printf("MiniGDB: Invalid breakpoint number.\n");
        return;
    }

    Breakpoint *temp = breakpoints;
    Breakpoint *prev = NULL;

    int count = 1;

    // Find requested breakpoint
    while (temp != NULL && count < number) {
        prev = temp;
        temp = temp->next;
        count++;
    }

    if (temp == NULL) {
        printf("MiniGDB: Breakpoint %d not found.\n", number);
        return;
    }

    // Calculate byte position
    unsigned int offset =
        temp->address - temp->aligned_address;

    unsigned long mask = 0xFFUL << (offset * 8);

    // Read current memory word
    errno = 0;

    long current = ptrace(
        PTRACE_PEEKDATA,
        pid,
        (void *)(uintptr_t)temp->aligned_address,
        NULL
    );

    if (current == -1 && errno != 0) {
        perror("PTRACE_PEEKDATA");
        return;
    }

    // Extract original instruction byte
    unsigned long original_byte =
        ((unsigned long)temp->original_word >> (offset * 8))
        & 0xFFUL;

    // Restore only the selected byte
    long restored =
        (current & ~(long)mask) |
        ((long)original_byte << (offset * 8));

    if (ptrace(
            PTRACE_POKEDATA,
            pid,
            (void *)(uintptr_t)temp->aligned_address,
            (void *)(uintptr_t)(unsigned long)restored
        ) == -1) {
        perror("PTRACE_POKEDATA");
        return;
    }

    // Remove node from linked list
    if (prev == NULL) {
        breakpoints = temp->next;
    }
    else {
        prev->next = temp->next;
    }

    printf("MiniGDB: Breakpoint %d deleted at 0x%llx\n",
           number, temp->address);

	free(temp->symbol);
    free(temp);
}


void disable_breakpoint(pid_t pid, int number)
{
    if (number <= 0) {
        printf("MiniGDB: Invalid breakpoint number.\n");
        return;
    }

    Breakpoint *temp = breakpoints;
    int count = 1;

    // Find requested breakpoint
    while (temp != NULL && count < number) {
        temp = temp->next;
        count++;
    }

    if (temp == NULL) {
        printf("MiniGDB: Breakpoint %d not found.\n", number);
        return;
    }

    if (!temp->enabled) {
        printf("MiniGDB: Breakpoint %d is already disabled.\n", number);
        return;
    }

    // Restore original instruction only if INT3 is installed
    if (temp->installed) {

        unsigned int offset =
            temp->address - temp->aligned_address;

        unsigned long mask = 0xFFUL << (offset * 8);

        errno = 0;

        long current = ptrace(
            PTRACE_PEEKDATA,
            pid,
            (void *)(uintptr_t)temp->aligned_address,
            NULL
        );

        if (current == -1 && errno != 0) {
            perror("PTRACE_PEEKDATA");
            return;
        }

        unsigned long original_byte =
            ((unsigned long)temp->original_word >> (offset * 8))
            & 0xFFUL;

        long restored =
            (current & ~(long)mask) |
            ((long)original_byte << (offset * 8));

        if (ptrace(
                PTRACE_POKEDATA,
                pid,
                (void *)(uintptr_t)temp->aligned_address,
                (void *)(uintptr_t)(unsigned long)restored
            ) == -1) {

            perror("PTRACE_POKEDATA");
            return;
        }

        temp->installed = 0;
    }

    temp->enabled = 0;

    printf("MiniGDB: Breakpoint %d disabled.\n", number);
}


void enable_breakpoint(pid_t pid, int number)
{
    if (number <= 0) {
        printf("MiniGDB: Invalid breakpoint number.\n");
        return;
    }

    Breakpoint *temp = breakpoints;
    int count = 1;

    // Find requested breakpoint
    while (temp != NULL && count < number) {
        temp = temp->next;
        count++;
    }

    if (temp == NULL) {
        printf("MiniGDB: Breakpoint %d not found.\n", number);
        return;
    }

    if (temp->enabled) {
        printf("MiniGDB: Breakpoint %d is already enabled.\n", number);
        return;
    }

    // Reinstall the breakpoint
    if (install_breakpoint(pid, temp) == -1) {
        printf("MiniGDB: Failed to enable breakpoint %d.\n", number);
        return;
    }

    temp->enabled = 1;

    printf("MiniGDB: Breakpoint %d enabled.\n", number);
}



void mark_breakpoints_uninstalled(void)
{
    Breakpoint *temp = breakpoints;

    while (temp != NULL) {

        temp->installed = 0;

        temp->address = 0;
        temp->aligned_address = 0;
        temp->original_word = 0;

        temp = temp->next;
    }

    printf("MiniGDB: Breakpoint definitions preserved.\n");
}


void cleanup_breakpoints(pid_t pid, int restore)
{
    Breakpoint *temp = breakpoints;

    while (temp != NULL) {

        if (restore && temp->enabled && temp->installed) {

            unsigned int offset =
                temp->address - temp->aligned_address;

            unsigned long mask = 0xFFUL << (offset * 8);

            errno = 0;

            long current = ptrace(
                PTRACE_PEEKDATA,
                pid,
                (void *)(uintptr_t)temp->aligned_address,
                NULL
            );

            if (current == -1 && errno != 0) {
                perror("Cleanup: PTRACE_PEEKDATA");
            }
            else {
                unsigned long original_byte =
                    ((unsigned long)temp->original_word >>
                     (offset * 8)) & 0xFFUL;

                long restored =
                    (current & ~(long)mask) |
                    ((long)original_byte << (offset * 8));

                if (ptrace(
                        PTRACE_POKEDATA,
                        pid,
                        (void *)(uintptr_t)temp->aligned_address,
                        (void *)(uintptr_t)(unsigned long)restored
                    ) == -1) {
                    perror("Cleanup: PTRACE_POKEDATA");
                }
            }
        }

        if (restore) {
            temp->installed = 0;
            temp = temp->next;
        }
        else {
            Breakpoint *next = temp->next;
            free(temp->symbol);
            free(temp);
            temp = next;
        }
    }

    if (!restore)
        breakpoints = NULL;

    printf("MiniGDB: Breakpoint cleanup completed.\n");
}


int get_load_bias(pid_t pid, unsigned long long *load_bias)
{
    char exe_link[64];
    char exe_path[4096];

    // Get the executable path of the traced process
    snprintf(exe_link, sizeof(exe_link),
             "/proc/%d/exe", pid);

    ssize_t len = readlink(
        exe_link,
        exe_path,
        sizeof(exe_path) - 1
    );

    if (len == -1) {
        perror("readlink");
        return -1;
    }

    exe_path[len] = '\0';

    /* ET_EXEC binaries are not relocated; their load bias is zero. */
    FILE *elf_file = fopen(exe_path, "rb");
    if (elf_file != NULL) {
        Elf64_Ehdr ehdr;
        if (fread(&ehdr, sizeof(ehdr), 1, elf_file) == 1 &&
            memcmp(ehdr.e_ident, ELFMAG, SELFMAG) == 0 &&
            ehdr.e_type == ET_EXEC) {
            fclose(elf_file);
            *load_bias = 0;
            return 0;
        }
        fclose(elf_file);
    }

    // Open the process memory mappings
    char maps_path[64];

    snprintf(maps_path, sizeof(maps_path),
             "/proc/%d/maps", pid);

    FILE *fp = fopen(maps_path, "r");

    if (fp == NULL) {
        perror("fopen maps");
        return -1;
    }

    char line[8192];

    while (fgets(line, sizeof(line), fp)) {

        unsigned long long start;
        unsigned long long end;
        unsigned long long offset;
        char permissions[5];

        if (sscanf(line, "%llx-%llx %4s %llx",
                   &start, &end, permissions, &offset) != 4) {
            continue;
        }

        // Find the executable's mapping with file offset zer        
	if (offset == 0 && strstr(line, exe_path) != NULL) {

            *load_bias = start;

            fclose(fp);
            return 0;
        }
    }

    fclose(fp);

    printf("MiniGDB: Executable mapping not found.\n");
    return -1;
}


int find_elf_symbol(const char *program,
                    const char *symbol_name,
                    unsigned long long *symbol_address)
{
    FILE *fp = fopen(program, "rb");

    if (fp == NULL) {
        perror("fopen ELF");
        return -1;
    }

    Elf64_Ehdr ehdr;

    if (fread(&ehdr, sizeof(ehdr), 1, fp) != 1) {
        printf("MiniGDB: Cannot read ELF header.\n");
        fclose(fp);
        return -1;
    }

    // Validate ELF file
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        printf("MiniGDB: Unsupported ELF file.\n");
        fclose(fp);
        return -1;
    }

    // Move to section header table
    if (fseek(fp, ehdr.e_shoff, SEEK_SET) != 0) {
        perror("fseek");
        fclose(fp);
        return -1;
    }

    Elf64_Shdr *sections =
        malloc(ehdr.e_shnum * sizeof(Elf64_Shdr));

    if (sections == NULL) {
        perror("malloc");
        fclose(fp);
        return -1;
    }

    if (fread(sections, sizeof(Elf64_Shdr),
              ehdr.e_shnum, fp) != ehdr.e_shnum) {
        printf("MiniGDB: Cannot read section headers.\n");
        free(sections);
        fclose(fp);
        return -1;
    }

    int found = 0;

    for (int i = 0; i < ehdr.e_shnum; i++) {

        if (sections[i].sh_type != SHT_SYMTAB)
            continue;

        Elf64_Shdr symtab = sections[i];

        Elf64_Shdr strtab = sections[symtab.sh_link];

        Elf64_Sym *symbols =
            malloc(symtab.sh_size);

        char *strings =
            malloc(strtab.sh_size);

        if (symbols == NULL || strings == NULL) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, symtab.sh_offset, SEEK_SET) != 0 ||
            fread(symbols, 1, symtab.sh_size, fp)
                != symtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, strtab.sh_offset, SEEK_SET) != 0 ||
            fread(strings, 1, strtab.sh_size, fp)
                != strtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        size_t count =
            symtab.sh_size / sizeof(Elf64_Sym);

        for (size_t j = 0; j < count; j++) {

            if (symbols[j].st_name >= strtab.sh_size)
                continue;

            if (ELF64_ST_TYPE(symbols[j].st_info) != STT_FUNC)
                continue;

            if (strcmp(strings + symbols[j].st_name,
                       symbol_name) == 0) {

                *symbol_address = symbols[j].st_value;
                found = 1;
                break;
            }
        }

        free(symbols);
        free(strings);

        if (found)
            break;
    }

    free(sections);
    fclose(fp);

    if (!found) {
        printf("MiniGDB: Symbol '%s' not found.\n",
               symbol_name);
        return -1;
    }

    return 0;
}

int find_elf_symbol_by_address(
    const char *program,
    unsigned long long runtime_address,
    unsigned long long load_bias,
    char *name,
    size_t name_size,
    unsigned long long *symbol_runtime,
    unsigned long long *offset)
{
    if (runtime_address < load_bias || name_size == 0)
        return -1;

    unsigned long long address = runtime_address - load_bias;

    FILE *fp = fopen(program, "rb");

    if (fp == NULL)
        return -1;

    Elf64_Ehdr ehdr;

    if (fread(&ehdr, sizeof(ehdr), 1, fp) != 1) {
        fclose(fp);
        return -1;
    }

    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        fclose(fp);
        return -1;
    }

    Elf64_Shdr *sections =
        malloc(ehdr.e_shnum * sizeof(Elf64_Shdr));

    if (sections == NULL) {
        fclose(fp);
        return -1;
    }

    if (fseek(fp, ehdr.e_shoff, SEEK_SET) != 0 ||
        fread(sections, sizeof(Elf64_Shdr),
              ehdr.e_shnum, fp) != ehdr.e_shnum) {
        free(sections);
        fclose(fp);
        return -1;
    }

    int found = 0;

    for (int i = 0; i < ehdr.e_shnum; i++) {

        if (sections[i].sh_type != SHT_SYMTAB)
            continue;

        Elf64_Shdr symtab = sections[i];

        if (symtab.sh_link >= ehdr.e_shnum)
            continue;

        Elf64_Shdr strtab = sections[symtab.sh_link];

        Elf64_Sym *symbols = malloc(symtab.sh_size);
        char *strings = malloc(strtab.sh_size);

        if (symbols == NULL || strings == NULL) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, symtab.sh_offset, SEEK_SET) != 0 ||
            fread(symbols, 1, symtab.sh_size, fp)
                != symtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, strtab.sh_offset, SEEK_SET) != 0 ||
            fread(strings, 1, strtab.sh_size, fp)
                != strtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        size_t count =
            symtab.sh_size / sizeof(Elf64_Sym);

        for (size_t j = 0; j < count; j++) {

            Elf64_Sym *sym = &symbols[j];

            if (ELF64_ST_TYPE(sym->st_info) != STT_FUNC)
                continue;

            if (sym->st_name >= strtab.sh_size)
                continue;

            if (sym->st_value > address)
                continue;

            if (sym->st_size == 0 ||
                address >= sym->st_value + sym->st_size)
                continue;

            char *symbol_name = strings + sym->st_name;

            if (memchr(symbol_name, '\0',
                       strtab.sh_size - sym->st_name) == NULL)
                continue;

            if (*symbol_name == '\0')
                continue;

            snprintf(name, name_size, "%s", symbol_name);

            *symbol_runtime = load_bias + sym->st_value;
            *offset = address - sym->st_value;

            found = 1;
            break;
        }

        free(symbols);
        free(strings);

        if (found)
            break;
    }

    free(sections);
    fclose(fp);

    return found ? 0 : -1;
}
void show_symbol_info(const char *program,
                      pid_t pid,
                      unsigned long long address)
{
    unsigned long long load_bias;
    unsigned long long symbol_address;
    unsigned long long offset;
    char name[256];

    if (get_load_bias(pid, &load_bias) == -1)
        return;

    if (find_elf_symbol_by_address(
            program, address, load_bias,
            name, sizeof(name),
            &symbol_address, &offset) == 0) {

        printf("Address  : 0x%llx\n", address);
        printf("Function : %s\n", name);
        printf("Start    : 0x%llx\n", symbol_address);
        printf("Offset   : +0x%llx\n", offset);
    }
    else {
        printf("MiniGDB: No function symbol found for 0x%llx\n",
               address);
    }
}

void list_elf_functions(const char *program, pid_t pid)
{
    FILE *fp = fopen(program, "rb");

    if (fp == NULL) {
        perror("fopen ELF");
        return;
    }

    Elf64_Ehdr ehdr;

    if (fread(&ehdr, sizeof(ehdr), 1, fp) != 1) {
        fclose(fp);
        return;
    }

    Elf64_Shdr *sections =
        malloc(ehdr.e_shnum * sizeof(Elf64_Shdr));

    if (sections == NULL) {
        fclose(fp);
        return;
    }

    if (fseek(fp, ehdr.e_shoff, SEEK_SET) != 0 ||
        fread(sections, sizeof(Elf64_Shdr),
              ehdr.e_shnum, fp) != ehdr.e_shnum) {
        free(sections);
        fclose(fp);
        return;
    }

    unsigned long long load_bias;

    if (get_load_bias(pid, &load_bias) == -1) {
        free(sections);
        fclose(fp);
        return;
    }

    printf("\n========== FUNCTIONS ==========\n");

    int found = 0;

    for (int i = 0; i < ehdr.e_shnum; i++) {

        if (sections[i].sh_type != SHT_SYMTAB)
            continue;

        Elf64_Shdr symtab = sections[i];

        if (symtab.sh_link >= ehdr.e_shnum)
            continue;

        Elf64_Shdr strtab = sections[symtab.sh_link];

        Elf64_Sym *symbols = malloc(symtab.sh_size);
        char *strings = malloc(strtab.sh_size);

        if (symbols == NULL || strings == NULL) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, symtab.sh_offset, SEEK_SET) != 0 ||
            fread(symbols, 1, symtab.sh_size, fp)
                != symtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        if (fseek(fp, strtab.sh_offset, SEEK_SET) != 0 ||
            fread(strings, 1, strtab.sh_size, fp)
                != strtab.sh_size) {
            free(symbols);
            free(strings);
            continue;
        }

        size_t count =
            symtab.sh_size / sizeof(Elf64_Sym);

        for (size_t j = 0; j < count; j++) {

            Elf64_Sym *sym = &symbols[j];

            if (ELF64_ST_TYPE(sym->st_info) != STT_FUNC)
                continue;
		
	if (sym->st_shndx == SHN_UNDEF)
    		continue;

            if (sym->st_name >= strtab.sh_size)
                continue;

            char *name = strings + sym->st_name;

            if (memchr(name, '\0',
                       strtab.sh_size - sym->st_name) == NULL)
                continue;

            if (*name == '\0')
                continue;

            printf("0x%llx  %s\n",
                   load_bias + sym->st_value, name);

            found = 1;
        }

        free(symbols);
        free(strings);

        break;
    }

    if (!found)
        printf("MiniGDB: No function symbols found.\n");

    printf("================================\n");

    free(sections);
    fclose(fp);
}

/* ---------------- SOURCE / DWARF HELPERS ---------------- */

static char *shell_quote(const char *input)
{
    size_t needed = 3;
    for (const char *p = input; *p; ++p)
        needed += (*p == '\'') ? 4 : 1;

    char *out = malloc(needed);
    if (!out)
        return NULL;

    char *q = out;
    *q++ = '\'';
    for (const char *p = input; *p; ++p) {
        if (*p == '\'') {
            memcpy(q, "'\\''", 4);
            q += 4;
        } else {
            *q++ = *p;
        }
    }
    *q++ = '\'';
    *q = '\0';
    return out;
}

static int get_link_address(const char *program, pid_t pid,
                            unsigned long long runtime,
                            unsigned long long *link_address)
{
    FILE *fp = fopen(program, "rb");
    if (!fp)
        return -1;

    Elf64_Ehdr eh;
    if (fread(&eh, sizeof(eh), 1, fp) != 1) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    if (eh.e_type == ET_DYN) {
        unsigned long long bias;
        if (get_load_bias(pid, &bias) == -1 || runtime < bias)
            return -1;
        *link_address = runtime - bias;
    } else {
        *link_address = runtime;
    }
    return 0;
}

static int source_location(const char *program, pid_t pid,
                           unsigned long long runtime,
                           char *file, size_t file_size,
                           int *line, char *function,
                           size_t function_size)
{
    unsigned long long link_address;
    if (get_link_address(program, pid, runtime, &link_address) == -1)
        return -1;

    char *quoted = shell_quote(program);
    if (!quoted)
        return -1;

    char command[PATH_MAX + 160];
    snprintf(command, sizeof(command),
             "addr2line -e %s -f -C 0x%llx 2>/dev/null", quoted,
             link_address);
    free(quoted);

    FILE *pipe = popen(command, "r");
    if (!pipe)
        return -1;

    char fn[512] = {0};
    char location[PATH_MAX] = {0};
    int ok = 0;
    if (fgets(fn, sizeof(fn), pipe) &&
        fgets(location, sizeof(location), pipe)) {
        fn[strcspn(fn, "\r\n")] = '\0';
        location[strcspn(location, "\r\n")] = '\0';
        char *colon = strrchr(location, ':');
        if (colon && strcmp(location, "??:0") != 0 &&
            strcmp(location, "??:?") != 0) {
            char *end;
            long n = strtol(colon + 1, &end, 10);
            if (end != colon + 1 && n > 0 && n <= INT_MAX) {
                *colon = '\0';
                snprintf(file, file_size, "%s", location);
                snprintf(function, function_size, "%s", fn);
                *line = (int)n;
                ok = 1;
            }
        }
    }
    pclose(pipe);
    return ok ? 0 : -1;
}

static void print_source_window(const char *filename, int center, int radius)
{
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        printf("MiniGDB: Cannot open source file '%s'.\n", filename);
        return;
    }

    char *linebuf = NULL;
    size_t cap = 0;
    ssize_t len;
    int number = 0;
    int first = center > radius ? center - radius : 1;
    int last = center + radius;

	if (radius > 0)
    printf("\n---- %s ----\n", filename);
    while ((len = getline(&linebuf, &cap, fp)) != -1) {
        (void)len;
        ++number;
	if (number >= first && number <= last) {
    	if (radius == 0)
        	printf("%d\t%s", number, linebuf);
    	else
        	printf("%c %5d  %s", number == center ? '>' : ' ',
        	       number, linebuf);
	}
        if (number >= last)
            break;
    }
    free(linebuf);
    fclose(fp);
}

static int source_line_address(const char *program, const char *wanted_file,
                               int wanted_line,
                               unsigned long long *link_address)
{
    char *quoted = shell_quote(program);
    if (!quoted)
        return -1;

    char command[PATH_MAX + 160];
    snprintf(command, sizeof(command),
             "readelf --debug-dump=decodedline --wide %s 2>/dev/null",
             quoted);
    free(quoted);

    FILE *pipe = popen(command, "r");
    if (!pipe)
        return -1;

    char row[2048];
    int found = 0;
    unsigned long long candidate = 0;
    const char *base = strrchr(wanted_file, '/');
    base = base ? base + 1 : wanted_file;

    while (fgets(row, sizeof(row), pipe)) {
        char name[PATH_MAX];
        char line_text[64];
        char address_text[64];
        if (sscanf(row, "%4095s %63s %63s", name, line_text,
                   address_text) != 3)
            continue;

        char *end_line;
        long n = strtol(line_text, &end_line, 10);
        if (end_line == line_text || *end_line != '\0' || n != wanted_line)
            continue;

        const char *name_base = strrchr(name, '/');
        name_base = name_base ? name_base + 1 : name;
        if (strcmp(name, wanted_file) != 0 && strcmp(name_base, base) != 0)
            continue;

        char *end_addr;
        unsigned long long addr = strtoull(address_text, &end_addr, 0);
        if (end_addr == address_text || *end_addr != '\0')
            continue;
        if (!found || addr < candidate) {
            candidate = addr;
            found = 1;
        }
    }
    pclose(pipe);
    if (!found)
        return -1;
    *link_address = candidate;
    return 0;
}

static void show_current_source(const char *program, pid_t pid)
{
    unsigned long long rip;
    char file[PATH_MAX], function[512];
    int line;
    if (get_current_rip(pid, &rip) == -1 ||
        source_location(program, pid, rip, file, sizeof(file),
                        &line, function, sizeof(function)) == -1) {
        printf("MiniGDB: No source line information at current address. "
               "Compile with -g.\n");
        return;
    }
    printf("At %s() - %s:%d\n", function, file, line);
    print_source_window(file, line, 5);
}

static void set_source_breakpoint(const char *program, pid_t pid,
                                  const char *specification,int temporary)
{
    char copy[PATH_MAX];
    snprintf(copy, sizeof(copy), "%s", specification);
    char *colon = strrchr(copy, ':');
    if (!colon) {
        printf("Usage: break FILE:LINE\n");
        return;
    }
    *colon++ = '\0';
    char *end;
    long line = strtol(colon, &end, 10);
    if (copy[0] == '\0' || end == colon || *end != '\0' ||
        line <= 0 || line > INT_MAX) {
        printf("Usage: break FILE:LINE\n");
        return;
    }

    unsigned long long link_address;
    if (source_line_address(program, copy, (int)line, &link_address) == -1) {
        printf("MiniGDB: No DWARF address found for %s:%ld. "
               "Check the filename and compile with -g.\n", copy, line);
        return;
    }

    FILE *fp = fopen(program, "rb");
    if (!fp) {
        perror("fopen ELF");
        return;
    }
    Elf64_Ehdr eh;
    if (fread(&eh, sizeof(eh), 1, fp) != 1) {
        fclose(fp);
        return;
    }
    fclose(fp);

    unsigned long long runtime = link_address;
    if (eh.e_type == ET_DYN) {
        unsigned long long bias;
        if (get_load_bias(pid, &bias) == -1)
            return;
        runtime += bias;
    }

    printf("MiniGDB: %s:%ld resolved to 0x%llx\n",
           copy, line, runtime);
    set_breakpoint(pid, runtime, NULL,temporary);
}


/* ---------------- SOURCE-LEVEL EXECUTION HELPERS ---------------- */

/* Temporarily remove INT3 breakpoints while single-stepping source code. */
static int remove_all_breakpoints_for_stepping(pid_t pid)
{
    Breakpoint *bp = breakpoints;
    while (bp) {
        if (bp->installed) {
            unsigned int offset = (unsigned int)(bp->address - bp->aligned_address);
            unsigned long mask = 0xFFUL << (offset * 8);
            errno = 0;
            long current = ptrace(PTRACE_PEEKDATA, pid,
                                  (void *)(uintptr_t)bp->aligned_address, NULL);
            if (current == -1 && errno != 0) { perror("PTRACE_PEEKDATA"); return -1; }
            unsigned long byte = ((unsigned long)bp->original_word >> (offset * 8)) & 0xFFUL;
            long restored = (current & ~(long)mask) | ((long)byte << (offset * 8));
            if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bp->aligned_address,
                       (void *)(uintptr_t)(unsigned long)restored) == -1) {
                perror("PTRACE_POKEDATA"); return -1;
            }
            bp->installed = 0;
        }
        bp = bp->next;
    }
    return 0;
}

static void restore_all_breakpoints_after_stepping(pid_t pid)
{
    Breakpoint *bp = breakpoints;
    while (bp) {
        if (bp->enabled && !bp->installed && install_breakpoint(pid, bp) == -1)
            fprintf(stderr, "MiniGDB: Could not reinstall breakpoint at 0x%llx\n", bp->address);
        bp = bp->next;
    }
}

/* 1 = stopped, 0 = exited, -1 = error. */
static int single_step_quiet(pid_t pid, int *stop_signal)
{
    int status;
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) { perror("PTRACE_SINGLESTEP"); return -1; }
    if (waitpid(pid, &status, 0) == -1) { perror("waitpid"); return -1; }
    if (WIFEXITED(status)) {
        printf("MiniGDB: Process exited with status %d\n", WEXITSTATUS(status));
        return 0;
    }
    if (WIFSIGNALED(status)) {
        printf("MiniGDB: Process terminated by signal %d\n", WTERMSIG(status));
        return 0;
    }
    if (!WIFSTOPPED(status)) { fprintf(stderr, "MiniGDB: Unexpected wait status.\n"); return -1; }
    *stop_signal = WSTOPSIG(status);
    return 1;
}

/* Stop at a return address, or when the source file/line changes. */
static int step_until_source_change(const char *program, pid_t pid,
                                    unsigned long long stop_address, int use_stop_address)
{
    char start_file[PATH_MAX], start_function[512];
    int start_line = 0;
    if (!use_stop_address) {
        unsigned long long current_rip;
        if (get_current_rip(pid, &current_rip) == -1 ||
            source_location(program, pid, current_rip,
                            start_file, sizeof(start_file), &start_line,
                            start_function, sizeof(start_function)) == -1) {
            printf("MiniGDB: No source line information. Compile with -g.\n");
            return -1;
        }
    }

    for (unsigned int count = 0; count < 100000; ++count) {
        int sig = 0;
        int result = single_step_quiet(pid, &sig);
        if (result <= 0) return result;
        if (sig != SIGTRAP) {
            printf("MiniGDB: Stopped by signal %d during source stepping.\n", sig);
            return 2;
        }
        unsigned long long rip;
        if (get_current_rip(pid, &rip) == -1) return -1;
        if (use_stop_address && rip == stop_address) return 1;
        if (!use_stop_address) {
            char file[PATH_MAX], function[512];
            int line;
            if (source_location(program, pid, rip, file, sizeof(file), &line,
                                function, sizeof(function)) == 0 &&
                (line != start_line || strcmp(file, start_file) != 0)) {
		print_source_window(file, line, 0);
			return 1;
            }
        }
    }
    printf("MiniGDB: Source stepping limit reached (100000 instructions).\n");
    return 1;
}

static int source_step_command(const char *program, pid_t pid)
{
    if (temp_bp.active && remove_temporary_breakpoint(pid) == -1) return -1;
    if (remove_all_breakpoints_for_stepping(pid) == -1) return -1;
    int result = step_until_source_change(program, pid, 0, 0);
    if (result != 0) restore_all_breakpoints_after_stepping(pid);
    invalidate_frames();
    return result;
}

/* Source-level next: a CALL is stepped through until its return address. */
static int source_next_command(const char *program, pid_t pid)
{
    unsigned long long rip;
    DecodedInstruction insn;
    char start_file[PATH_MAX], start_function[512];
    int start_line;

    if (get_current_rip(pid, &rip) == -1 || decode_instruction(pid, rip, &insn) == -1)
        return -1;
    if (source_location(program, pid, rip, start_file, sizeof(start_file),
                        &start_line, start_function, sizeof(start_function)) == -1) {
        printf("MiniGDB: No source line information. Compile with -g.\n");
        return -1;
    }
    if (temp_bp.active && remove_temporary_breakpoint(pid) == -1) return -1;
    if (remove_all_breakpoints_for_stepping(pid) == -1) return -1;

    int result;
    if (insn.id == X86_INS_CALL) {
        unsigned long long ret = rip + insn.size;
        printf("MiniGDB: CALL detected; stepping over to 0x%llx\n", ret);
        result = step_until_source_change(program, pid, ret, 1);
        if (result == 1) {
            unsigned long long after_call;
            char file[PATH_MAX], function[512];
            int line;
            if (get_current_rip(pid, &after_call) == 0 &&
                source_location(program, pid, after_call, file, sizeof(file),
                                &line, function, sizeof(function)) == 0 &&
                (line != start_line || strcmp(file, start_file) != 0)) {
		print_source_window(file, line, 0);
            } else {
                result = step_until_source_change(program, pid, 0, 0);
            }
        }
    } else {
        result = step_until_source_change(program, pid, 0, 0);
    }
    if (result != 0) restore_all_breakpoints_after_stepping(pid);
    invalidate_frames();
    return result;
}

/* finish relies on the standard x86-64 frame-pointer return-address slot. */
static int finish_command(pid_t pid)
{
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) { perror("PTRACE_GETREGS"); return -1; }
    if (regs.rbp < 4096 ||
        (regs.rbp % sizeof(unsigned long long)) != 0 ||
        regs.rbp > ULLONG_MAX - sizeof(unsigned long long)) {
        printf("MiniGDB: Invalid or unavailable frame pointer.\n");
        printf("MiniGDB: Ensure the function prologue has executed and "
               "compile with -fno-omit-frame-pointer.\n");
        return -1;
    }
    errno = 0;
    long value = ptrace(PTRACE_PEEKDATA, pid,
                        (void *)(uintptr_t)(regs.rbp + sizeof(unsigned long long)), NULL);
    if (value == -1 && errno != 0) { perror("PTRACE_PEEKDATA return address"); return -1; }
    unsigned long long ret = (unsigned long long)(unsigned long)value;
    if (!ret) { printf("MiniGDB: Invalid return address in current frame.\n"); return -1; }
    if (temp_bp.active && remove_temporary_breakpoint(pid) == -1) return -1;
    if (remove_all_breakpoints_for_stepping(pid) == -1) return -1;
    printf("MiniGDB: Finishing current function; return address 0x%llx\n", ret);
    int result = step_until_source_change(NULL, pid, ret, 1);

    if (result == 1) {
        unsigned long long current_rip = 0;
        if (get_current_rip(pid, &current_rip) == 0 && current_rip == ret) {
            printf("MiniGDB: Function returned successfully.\n");
            printf("MiniGDB: Stopped at return address 0x%llx\n", ret);
        } else {
            printf("MiniGDB: Finish operation stopped, but return address "
                   "could not be confirmed.\n");
        }
    }

    /* Do not access tracee memory after it has exited. */
    if (result == 1 || result == 2 || result == -1)
        restore_all_breakpoints_after_stepping(pid);

    invalidate_frames();
    return result;
}

/* ---------------- END SOURCE-LEVEL EXECUTION HELPERS ---------------- */

/* ---------------- END SOURCE / DWARF HELPERS ---------------- */

/* Convert short commands into full commands */
static void expand_alias(char *command, size_t size)
{
    struct
    {
        const char *alias;
        const char *full;
    } aliases[] = {
        {"b",      "break"},
        {"c",      "continue"},
        {"r",      "run"},
        {"s",      "step"},
        {"n",      "next"},
        {"si",     "stepi"},
        {"ni",     "nexti"},
        {"fin",    "finish"},
        {"p",      "print"},
        {"l",      "list"},
        {"d",      "delete"},
        {"i b",    "info breakpoints"},
        {"i r",    "info registers"},
        {"i lo",   "info locals"},
        {"i args", "info args"},
        {"disas",  "disassemble"},
        {"f",      "frame"},
	{"disp",   "display"},
    	{"undisp", "undisplay"},
   	{"i disp", "info display"},
	{"tb", "tbreak"},
        {"h",      "help"},
        {"q",      "quit"}
    };

    char temp[512];
    size_t i, len;

    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); i++)
    {
        len = strlen(aliases[i].alias);

        if (strncmp(command, aliases[i].alias, len) == 0 &&
            (command[len] == '\0' || command[len] == ' '))
        {
            int ret = snprintf(temp, sizeof(temp), "%s%s",
                               aliases[i].full, command + len);

            if (ret < 0 || (size_t)ret >= sizeof(temp) ||
                (size_t)ret >= size)
            {
                printf("MiniGDB: Command too long\n");
                return;
            }

            strcpy(command, temp);
            return;
        }
    }
}

#define MAX_DISPLAYS 16
#define MAX_EXPRESSION 256

static char display_expr[MAX_DISPLAYS][MAX_EXPRESSION];

/* Register a new display expression */
static void add_display(const char *program, pid_t pid,
                        const char *expr)
{
    if (*expr == '\0' || strlen(expr) >= MAX_EXPRESSION)
    {
        printf("Invalid display expression\n");
        return;
    }

    for (int i = 0; i < MAX_DISPLAYS; i++)
    {
        if (display_expr[i][0] == '\0')
        {
            strcpy(display_expr[i], expr);

            printf("%d: ", i + 1);
            dwarf_print_expression(program, pid, expr);

            return;
        }
    }

    printf("MiniGDB: Display list is full.\n");
}

/* Remove a display expression */
static void remove_display(int number)
{
    if (number < 1 || number > MAX_DISPLAYS ||
        display_expr[number - 1][0] == '\0')
    {
        printf("MiniGDB: Invalid display number.\n");
        return;
    }

    display_expr[number - 1][0] = '\0';

    printf("MiniGDB: Display %d removed.\n", number);
}

/* List registered display expressions */
static void info_display(void)
{
    int found = 0;

    printf("\n===== AUTO DISPLAY LIST =====\n");
    printf("Number\tExpression\n");

    for (int i = 0; i < MAX_DISPLAYS; i++)
    {
        if (display_expr[i][0] != '\0')
        {
            printf("%d\t%s\n", i + 1, display_expr[i]);
            found = 1;
        }
    }

    if (!found)
        printf("No display expressions registered.\n");

    printf("=============================\n");
}

/* Evaluate all registered expressions */
static void show_displays(const char *program, pid_t pid)
{
    for (int i = 0; i < MAX_DISPLAYS; i++)
    {
        if (display_expr[i][0] != '\0')
        {
            printf("%d: ", i + 1);

            dwarf_print_expression(program, pid,
                                   display_expr[i]);
        }
    }
}
/* Terminate the target and preserve breakpoint definitions */
static int terminate_target(pid_t pid)
{
    int status;
    pid_t ret;

    /* Verify that the target is still our child */
    do {
        ret = waitpid(pid, &status, WNOHANG);
    } while (ret == -1 && errno == EINTR);

    if (ret == -1)
    {
        if (errno != ECHILD)
        {
            perror("waitpid");
            return -1;
        }
    }
    else if (ret == 0 ||
             (!WIFEXITED(status) && !WIFSIGNALED(status)))
    {
        if (kill(pid, SIGKILL) == -1 && errno != ESRCH)
        {
            perror("kill");
            return -1;
        }

        do
        {
            do {
                ret = waitpid(pid, &status, 0);
            } while (ret == -1 && errno == EINTR);

            if (ret == -1)
            {
                if (errno == ECHILD)
                    break;

                perror("waitpid");
                return -1;
            }
        }
        while (!WIFEXITED(status) && !WIFSIGNALED(status));
    }

    /* Reset the old process information */
    memset(&temp_bp, 0, sizeof(temp_bp));

    mark_breakpoints_uninstalled();
    invalidate_frames();

    printf("MiniGDB: Target process terminated.\n");

    return 0;
}
/* Modify CPU register values */
static void set_register(pid_t pid, const char *expression)
{
    struct user_regs_struct regs;

    char name[16];
    char *end;
    int pos = 0;

    unsigned long long value;
    unsigned long long *reg = NULL;

    /* Extract register name */
    if (sscanf(expression,
               " $%15[a-zA-Z0-9] = %n",
               name, &pos) != 1 || pos == 0)
    {
        printf("Usage: set $REGISTER = VALUE\n");
        return;
    }

    /* Extract register value */
    errno = 0;

    value = strtoull(expression + pos, &end, 0);

    if (!isdigit((unsigned char)expression[pos]) ||
        end == expression + pos || errno != 0)
    {
        printf("MiniGDB: Invalid register value.\n");
        return;
    }

    while (isspace((unsigned char)*end))
        end++;

    if (*end != '\0')
    {
        printf("MiniGDB: Invalid register value.\n");
        return;
    }

    /* Read current CPU registers */
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1)
    {
        perror("PTRACE_GETREGS");
        return;
    }

    /* Identify the requested register */
    if (strcmp(name, "rax") == 0)
        reg = &regs.rax;

    else if (strcmp(name, "rbx") == 0)
        reg = &regs.rbx;

    else if (strcmp(name, "rcx") == 0)
        reg = &regs.rcx;

    else if (strcmp(name, "rdx") == 0)
        reg = &regs.rdx;

    else if (strcmp(name, "rsi") == 0)
        reg = &regs.rsi;

    else if (strcmp(name, "rdi") == 0)
        reg = &regs.rdi;

    else
    {
        printf("MiniGDB: Unsupported register '%s'.\n", name);
        return;
    }

    unsigned long long old_value = *reg;

    /* Modify selected register */
    *reg = value;

    /* Write updated registers */
    if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) == -1)
    {
        perror("PTRACE_SETREGS");
        return;
    }

    invalidate_frames();

    printf("MiniGDB: $%s changed from 0x%llx to 0x%llx\n",
           name, old_value, value);
}
void start_debugger(const char *program, char *args[])
{
    int stop_signal;
    char command[512];
    int running = 1;
    int session_active = 1;
    pid_t pid = launch_program(program, args);

    if (pid == -1) 
    {
        printf("MiniGDB: Failed to launch program.\n");
        return;
    }

    printf("MiniGDB: Debugging process %d\n", pid);

    while (session_active) {

        printf("\nMiniGDB> ");
        fflush(stdout);


	if (fgets(command, sizeof(command), stdin) == NULL) {

    printf("MiniGDB: Input closed. Cleaning up.\n");

    if (running) {
        cleanup_breakpoints(pid, 1);
        kill(pid, SIGKILL);

        waitpid(pid, NULL, 0);
    }
    else {
        cleanup_breakpoints(pid, 0);
    }

    running = 0;
    session_active = 0;
    break;
}

        command[strcspn(command, "\n")] = '\0';
	expand_alias(command, sizeof(command));
	if (!running &&
    strcmp(command, "run") != 0 &&
    strcmp(command, "kill") != 0 &&
    strcmp(command, "info breakpoints") != 0 &&
    strcmp(command, "help") != 0 &&
    strcmp(command, "quit") != 0)
{
    printf("MiniGDB: No active process. Use 'run' to start the program.\n");
    continue;
}
if (strcmp(command, "run") == 0)
{
    if (running)
    {
        printf("MiniGDB: Restarting active process...\n");

        if (terminate_target(pid) == -1)
            continue;

        running = 0;
    }

    memset(&temp_bp, 0, sizeof(temp_bp));
    invalidate_frames();

    pid = launch_program(program, args);

    if (pid == -1)
    {
        printf("MiniGDB: Failed to restart program.\n");
        running = 0;
    }
    else
    {
        running = 1;

        printf("MiniGDB: Debugging process %d\n", pid);

        reinstall_breakpoints(pid, program);
    }
}
else if (strcmp(command, "kill") == 0)
{
    if (!running)
    {
        printf("MiniGDB: No active process.\n");
    }
    else
    {
        if (terminate_target(pid) == 0)
        {
            running = 0;
        }
    }
}
else if (strcmp(command, "step") == 0) {
    int r = source_step_command(program, pid);
    if (r == 0) { running = 0; mark_breakpoints_uninstalled(); }
    else if (r == 2) printf("MiniGDB: Target remains stopped after a signal.\n");
}
else if (strcmp(command, "next") == 0) {
    int r = source_next_command(program, pid);
    if (r == 0) { running = 0; mark_breakpoints_uninstalled(); }
    else if (r == 2) printf("MiniGDB: Target remains stopped after a signal.\n");
}
else if (strcmp(command, "finish") == 0) {
    int r = finish_command(pid);
    if (r == 0) { running = 0; mark_breakpoints_uninstalled(); }
    else if (r == 2) printf("MiniGDB: Target remains stopped after a signal.\n");
}
else if (strcmp(command, "stepi") == 0) {
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) { perror("PTRACE_SINGLESTEP"); break; }
    running = wait_for_process(pid, &stop_signal);
    invalidate_frames();
}

	else if (strcmp(command, "continue") == 0)
	{
   	 if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) {
        perror("PTRACE_CONT");
        break;
    }

    running = wait_for_process(pid, &stop_signal);
	if (!running) {
    printf("MiniGDB: Target process has exited.\n");
	mark_breakpoints_uninstalled();
	}
    if (running && stop_signal == SIGTRAP && breakpoints != NULL) {

        int result = handle_breakpoint(pid);

        if (result == 0) {
            printf("MiniGDB: SIGTRAP detected\n");
        }
	else if (result == 2) {
    		running = 0;
	}
        else if (result == -1) {
            printf("MiniGDB: Breakpoint recovery failed\n");
        }
    }
    else if (stop_signal == SIGTRAP) {
        printf("MiniGDB: SIGTRAP detected\n");
    }
	invalidate_frames();
	}

else if (strcmp(command, "nexti") == 0)
{
    nexti_instruction(pid);
	invalidate_frames();
}

	
	else if (strcmp(command, "info breakpoints") == 0)
	{
    show_breakpoints();
	}

	else if (strcmp(command, "loadbias") == 0)
	{
    unsigned long long bias;

    if (get_load_bias(pid, &bias) == 0) {
        printf("MiniGDB: Load bias = 0x%llx\n", bias);
    }	
	}

	else if (strcmp(command, "registers") == 0 ||
         strcmp(command, "info registers") == 0)
	{
        show_registers(pid);
	}

	else if (strcmp(command, "info args") == 0)
	{
        dwarf_show_variables(program, pid, 1);
	}
	else if (strcmp(command, "info locals") == 0)
	{
        dwarf_show_variables(program, pid, 0);
	}
	else if (strncmp(command, "print ", 6) == 0)
	{
        dwarf_print_expression(program, pid, command + 6);
	}

else if (strncmp(command, "set var ", 8) == 0)
{
    dwarf_set_variable(program, pid, command + 8);
}
else if (strncmp(command, "set $", 5) == 0)
{
    set_register(pid, command + 4);
}

else if (strncmp(command, "display ", 8) == 0)
{
    add_display(program, pid, command + 8);
}

else if (strcmp(command, "display") == 0)
{
    show_displays(program, pid);
}

else if (strcmp(command, "info display") == 0)
{
    info_display();
}

else if (strncmp(command, "undisplay ", 10) == 0)
{
    char *end;
    long number = strtol(command + 10, &end, 10);

    if (end == command + 10 || *end != '\0' ||
        number < 1 || number > MAX_DISPLAYS)
    {
        printf("Usage: undisplay NUMBER\n");
    }
    else
    {
        remove_display((int)number);
    }
}
else if (strncmp(command, "disassemble", 11) == 0 &&
         (command[11] == '\0' || command[11] == ' '))
{
    handle_disassemble_command(pid, command + 11);
}
	
	else if (strncmp(command, "memory ", 7) == 0)
	{
    unsigned long long address;

    if (sscanf(command + 7, "%llx", &address) == 1) {
        show_memory(pid, address);
    }
    else {
        printf("Usage: memory ADDRESS\n");
    }
	}
	
	else if (command[0] == 'x' &&
         (command[1] == '\0' || command[1] == '/' ||
          command[1] == ' '))
{
    handle_examine_command(pid, command + 1);
}
	
	else if (strncmp(command, "delete ", 7) == 0)
	{
    int number;

    if (sscanf(command + 7, "%d", &number) == 1) {
        delete_breakpoint(pid, number);
    }
    else {
        printf("Usage: delete NUMBER\n");
    }
	}
	
else if (strcmp(command, "bt") == 0 ||
         strcmp(command, "backtrace") == 0)
{
    show_backtrace(pid,program);
}

else if (strncmp(command, "frame ", 6) == 0)
{
    char *end;
    long number = strtol(command + 6, &end, 10);

    if (end == command + 6 || *end != '\0' ||
        number < 0 || number >= 64) {
        printf("Usage: frame NUMBER\n");
    }
    else {
        select_frame(pid, (int)number);
    }
}
else if (strcmp(command, "frame") == 0)
{
    if (frames_pid != pid || selected_frame < 0) {
        printf("MiniGDB: Run 'bt' first.\n");
    }
    else {
        printf("Currently selected frame: #%d\n",
               selected_frame);
    }
}
else if (strcmp(command, "up") == 0)
{
    if (frames_pid != pid || selected_frame < 0)
    {
        printf("MiniGDB: Run 'bt' first.\n");
    }
    else if (selected_frame + 1 >= debug_frame_count)
    {
        printf("MiniGDB: Already at the oldest frame.\n");
    }
    else
    {
        select_frame(pid, selected_frame + 1);
    }
}

else if (strcmp(command, "down") == 0)
{
    if (frames_pid != pid || selected_frame < 0)
    {
        printf("MiniGDB: Run 'bt' first.\n");
    }
    else if (selected_frame == 0)
    {
        printf("MiniGDB: Already at the newest frame.\n");
    }
    else
    {
        select_frame(pid, selected_frame - 1);
    }
}

else if (strcmp(command, "info frame") == 0)
{
    show_frame_info(pid);
}
else if (strcmp(command, "info stack") == 0)
{
    show_stack_info(pid);
}

else if (strcmp(command, "list") == 0 ||
         strncmp(command, "list ", 5) == 0)
{
    if (command[4] == '\0' || command[4] == ' ') {
        if (command[4] == '\0') {
            show_current_source(program, pid);
        } else {
            char spec[PATH_MAX];
            snprintf(spec, sizeof(spec), "%s", command + 5);
            char *colon = strrchr(spec, ':');
            if (!colon) {
                printf("Usage: list [FILE:LINE]\n");
            } else {
                *colon++ = '\0';
                char *end;
                long line = strtol(colon, &end, 10);
                if (spec[0] == '\0' || end == colon || *end != '\0' ||
                    line <= 0 || line > INT_MAX)
                    printf("Usage: list [FILE:LINE]\n");
                else
                    print_source_window(spec, (int)line, 5);
            }
        }
    }
}
else if (strcmp(command, "where") == 0 ||
         strcmp(command, "info source") == 0)
{
    unsigned long long rip;
    char file[PATH_MAX], function[512];
    int line;
    if (get_current_rip(pid, &rip) == 0 &&
        source_location(program, pid, rip, file, sizeof(file),
                        &line, function, sizeof(function)) == 0)
        printf("%s at %s:%d (0x%llx)\n", function, file, line, rip);
    else
        printf("MiniGDB: No source location. Compile target with -g.\n");
}

else if (strncmp(command, "info symbol ", 12) == 0)
{
    unsigned long long address;
    char *end;

    address = strtoull(command + 12, &end, 0);

    if (end == command + 12 || *end != '\0') {
        printf("Usage: info symbol ADDRESS\n");
    }
    else {
        show_symbol_info(program, pid, address);
    }
}
else if (strcmp(command, "info functions") == 0)
{
    list_elf_functions(program, pid);
}

	
else if (strncmp(command, "disable ", 8) == 0)
{
    int number;

    if (sscanf(command + 8, "%d", &number) == 1) {
        disable_breakpoint(pid, number);
    }
    else {
        printf("Usage: disable NUMBER\n");
    }
}


else if (strncmp(command, "enable ", 7) == 0)
{
    int number;

    if (sscanf(command + 7, "%d", &number) == 1) {
        enable_breakpoint(pid, number);
    }
    else {
        printf("Usage: enable NUMBER\n");
    }
}

else if (strncmp(command, "break ", 6) == 0 ||
         strncmp(command, "tbreak ", 7) == 0)
{
    int temporary = (command[0] == 't');

    char *argument = command +
                     (temporary ? 7 : 6);

    char *end;
    unsigned long long address;

    /* Source-line breakpoint */
    char *colon = strrchr(argument, ':');

    if (colon != NULL &&
        isdigit((unsigned char)colon[1]))
    {
        set_source_breakpoint(program, pid,
                              argument, temporary);
    }
    else
    {
        errno = 0;

        address = strtoull(argument, &end, 16);

        while (*end == ' ' || *end == '\t')
            end++;

        /* Address breakpoint */
        if (isdigit((unsigned char)argument[0]) &&
            end != argument &&
            *end == '\0' &&
            errno == 0)
        {
            set_breakpoint(pid, address, NULL,
                           temporary);
        }
        else
        {
            /* Function breakpoint */
            unsigned long long symbol_address;
            unsigned long long load_bias;

            if (find_elf_symbol(program, argument,
                                &symbol_address) == 0)
            {
                if (get_load_bias(pid, &load_bias) == 0)
                {
                    address = load_bias + symbol_address;

                    printf("MiniGDB: Symbol '%s' "
                           "resolved to 0x%llx\n",
                           argument, address);

                    set_breakpoint(pid, address,
                                   argument, temporary);
                }
            }
        }
    }
}	

	
	else if (strcmp(command, "quit") == 0) {

    printf("MiniGDB: Terminating debugged process\n");

	if (running) {
    cleanup_breakpoints(pid, 1);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}
else {
    cleanup_breakpoints(pid, 0);
}

running = 0;
session_active = 0;

	}

        else if (strcmp(command, "help") == 0) {

            printf("Available commands:\n");
            printf("step       - Execute until the next source line\n");
            printf("next       - Execute next source line, stepping over calls\n");
            printf("finish     - Run until the current function returns\n");
            printf("info registers - Display CPU registers\n");
            printf("info args     - Display current function arguments\n");
            printf("info locals   - Display current function local variables\n");
            printf("print NAME    - Print a variable\n");
            printf("print *PTR    - Dereference a pointer\n");
            printf("print ARR[N]  - Print an array element\n");
            printf("stepi      - Execute one machine instruction\n");
            printf("continue   - Resume process\n");
	printf("loadbias    - Display executable load bias\n");
	printf("registers / info registers - Display CPU registers\n");            
	printf("disassemble             Disassemble instructions at current RIP\n");
	printf("disassemble ADDRESS     Disassemble from specified address\n");
	printf("disassemble ADDRESS 20  Disassemble 20 instructions\n");
	printf("break ADDRESS/SYMBOL - Set a breakpoint\n");
	printf("x ADDRESS          Examine one 8-byte value\n");
	printf("x/16xb ADDRESS     Examine 16 bytes\n");
	printf("x/4xg ADDRESS      Examine four 8-byte values\n");
	printf("x/s ADDRESS       Examine a string\n");
	printf("info symbol ADDRESS - Identify the function at an address\n");
printf("info functions      - List executable function symbols\n");
	printf("break ADDRESS - Insert a software breakpoint\n");
	printf("delete NUMBER - Delete a breakpoint\n");
	printf("info breakpoints - Display all breakpoints\n");
	printf("memory ADDRESS - Inspect 8 bytes of process memory\n");
	printf("bt         - Display backtrace\n");
	printf("backtrace  - Display call stack\n");
	printf("list       - Show source around current instruction\n");
	printf("list FILE:LINE - Show source around a specified line\n");
	printf("where      - Show current source file and line\n");
	printf("break FILE:LINE - Set a source-line breakpoint\n");
	printf("frame NUMBER       - Select a stack frame\n");
printf("frame              - Show selected frame number\n");
printf("info frame         - Display selected frame information\n");
printf("info stack         - Display stack frame chain\n");
printf("set var NAME = VALUE - Modify an integer variable\n");
printf("display EXPR - Automatically display expression\n");
printf("display      - Show registered expression values\n");
printf("info display - List display expressions\n");
printf("undisplay N  - Remove display number N\n");
printf("tbreak SYMBOL/ADDRESS/FILE:LINE - Temporary breakpoint\n");
printf("set $REG = VALUE - Modify CPU register value\n");
	printf("help       - Display commands\n");
            printf("quit       - Exit debugger\n");
        
	printf("\nShort Command Aliases:\n");
printf("b      - break\n");
printf("c      - continue\n");
printf("r      - run\n");
printf("s      - step\n");
printf("n      - next\n");
printf("si     - stepi\n");
printf("ni     - nexti\n");
printf("fin    - finish\n");
printf("p      - print\n");
printf("l      - list\n");
printf("d      - delete\n");
printf("i b    - info breakpoints\n");
printf("i r    - info registers\n");
printf("i lo   - info locals\n");
printf("i args - info args\n");
printf("disas  - disassemble\n");
printf("f      - frame\n");
printf("up         - Select caller stack frame\n");
printf("down       - Select callee stack frame\n");
printf("run        - Start or restart target program\n");
printf("kill       - Terminate target without exiting debugger\n");
printf("h      - help\n");
printf("q      - quit\n");
	}
        else {
            printf("Unknown command. Type 'help'.\n");
        }
/* Automatically display expressions after execution */
if (running &&
    (strcmp(command, "continue") == 0 ||
     strcmp(command, "step") == 0 ||
     strcmp(command, "next") == 0 ||
     strcmp(command, "stepi") == 0 ||
     strcmp(command, "nexti") == 0 ||
     strcmp(command, "finish") == 0))
{
    struct user_regs_struct regs;

    /* Verify that the target is available and stopped. */
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) != -1)
    {
        show_displays(program, pid);
    }
}
    }
	cleanup_breakpoints(pid, 0);
    printf("MiniGDB: Debugging session ended.\n");
}
