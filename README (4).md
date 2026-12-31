# TraceCore — GDB-Inspired Linux Debugger

**A lightweight source-level and instruction-level debugger for Linux x86-64, written in C.**

[![Language](https://img.shields.io/badge/Language-C-00599C)](https://en.wikipedia.org/wiki/C_(programming_language))
[![Platform](https://img.shields.io/badge/Platform-Linux-FCC624)](https://www.kernel.org/)
![Architecture](https://img.shields.io/badge/Architecture-x86__64-555)
![Interface](https://img.shields.io/badge/Interface-CLI-2C3E50)

## Overview

TraceCore (command name: `mgdb`) is an educational debugger inspired by GNU GDB. It explores how a debugger controls another Linux process, resolves executable symbols, reads debugging information, examines memory and registers, and modifies the state of a running program.

Rather than wrapping GNU GDB, TraceCore implements its own command parser and debugging engine using Linux `ptrace()`, ELF, DWARF and Capstone. It focuses on native C programs compiled with debugging information and conventional x86-64 stack frames.

| Project at a glance | |
| :--- | :--- |
| Language | C |
| Platform | Linux / WSL (x86-64) |
| Executable | `mgdb` |
| Source and header files | 5 |
| Total source lines | 6,138 (including comments and blank lines) |
| Named command forms | 42, plus 23 short aliases |
| Libraries | Capstone, libdw, libelf |

> TraceCore is a learning-oriented implementation of essential debugging mechanisms, not a drop-in replacement for GNU GDB. The feature list describes functionality present in the reviewed source; full regression testing remains necessary.

## Features

| Module | Implemented functionality |
| :--- | :--- |
| Execution control | Launch, restart, terminate, continue, source stepping, instruction stepping and function return |
| Breakpoints | Function, direct address and source-line breakpoints; temporary breakpoints; enable, disable, delete and hit counters |
| Variables | Inspect locals, arguments, available globals, arrays, pointers, structures, unions and selected expressions |
| Runtime modification | Modify supported memory-resident signed integers and six general-purpose CPU registers |
| Automatic display | Register, list, evaluate and remove up to 16 expressions; reevaluate after supported execution stops |
| Registers | Inspect nine x86-64 CPU registers |
| Memory | Examine raw memory, hexadecimal bytes, four-byte words, eight-byte values and strings |
| Stack analysis | Frame-pointer-based backtrace, frame selection and caller/callee navigation |
| Source inspection | Display source windows and resolve the current instruction to a source location |
| Symbols and disassembly | ELF function symbols, runtime load bias, address-to-symbol lookup and Capstone instruction decoding |
| CLI | Help, short command aliases, input validation and session cleanup |

## Architecture

```mermaid
flowchart TD
    U["User · mgdb command line"] --> CLI["Command parser and alias expansion"]
    CLI --> E["Debugging engine · debugger.c"]
    CLI --> V["Variable inspector · dwarf_vars.c"]
    E --> P["Process control and breakpoint manager"]
    E --> S["ELF symbols, source lines and stack frames"]
    E --> C["Capstone disassembly"]
    V --> D["DWARF types and variable locations"]
    P --> K["Linux kernel · ptrace / waitpid"]
    V --> K
    S --> K
    C --> K
    K <--> T["Target process · registers, memory, instructions"]
```

### How it works

1. **Launch:** `fork()` creates a child process. The child requests tracing through `PTRACE_TRACEME`, then loads the target executable with `execv()`. The parent uses `waitpid()` to receive the initial tracing stop.
2. **Resolve:** ELF symbols, the executable load bias and DWARF information provide function addresses, source locations and variable metadata.
3. **Control:** The command loop invokes the appropriate debugging routine. `PTRACE_CONT` resumes execution and `PTRACE_SINGLESTEP` executes one machine instruction on a normal stepping stop.
4. **Inspect:** `PTRACE_GETREGS` reads CPU registers, and `PTRACE_PEEKDATA` reads the target's memory. DWARF helps locate supported variables; Capstone decodes machine instruction bytes.
5. **Modify:** Supported integer values are written using a read-modify-write operation with `PTRACE_POKEDATA`. Register changes use `PTRACE_GETREGS` followed by `PTRACE_SETREGS`.
6. **Stop or restart:** The debugger monitors target state changes, maintains breakpoint records and can terminate or relaunch the child without ending the debugging session.

### Software breakpoint mechanism

```text
Resolve target address → save original instruction byte
               ↓
Insert INT 3 (0xCC) → resume target
               ↓
CPU breakpoint exception → SIGTRAP → waitpid()
               ↓
Restore original byte → adjust RIP
               ↓
Permanent: single-step original instruction and reinsert breakpoint
Temporary: remove breakpoint record and return to command prompt
```

Only the breakpoint byte is changed within its containing machine word, preserving neighbouring bytes. A linked list stores breakpoint addresses, saved instruction data, state, type and hit counts.

### Linux system calls and libraries

| Interface | Purpose |
| :--- | :--- |
| `fork()`, `execv()` | Launch a separate target process |
| `waitpid()` | Observe process exits, stops and signal events |
| `kill()` | Terminate the traced child |
| `PTRACE_TRACEME` | Establish parent-child tracing |
| `PTRACE_CONT` / `PTRACE_SINGLESTEP` | Continue / single-step execution |
| `PTRACE_GETREGS` / `PTRACE_SETREGS` | Read / update register state |
| `PTRACE_PEEKDATA` / `PTRACE_POKEDATA` | Read / write memory words |
| ELF | Executable sections and symbol resolution |
| DWARF / libdw | Source-level debugging metadata and variable locations |
| Capstone | x86-64 instruction disassembly |

## Repository structure

```text
TraceCore/
├── main.c          # CLI entry point and target arguments
├── debugger.c      # Process control, breakpoints, registers, memory and CLI
├── debugger.h      # Debugger interface
├── dwarf_vars.c    # DWARF variable inspection and integer modification
├── dwarf_vars.h    # DWARF interface
└── README.md
```

## Build and run

### 1. Install dependencies

Use a Linux x86-64 system or WSL Ubuntu, not the Windows native compiler.

```bash
sudo apt update
sudo apt install git build-essential libcapstone-dev libdw-dev libelf-dev binutils
```

### 2. Clone and build

```bash
git clone https://github.com/Muppuri-Chandu/TraceCore.git
cd TraceCore
gcc -g main.c debugger.c dwarf_vars.c -o mgdb -lcapstone -ldw -lelf
```

The source entry point should be named `main.c` in the repository.

### 3. Run a target

```bash
./mgdb ./program
```

Target arguments can follow the executable path. The debugger launches the target automatically and stops at the initial tracing event. Use `continue` to resume it. The existing prompt is `MiniGDB>`.

### 4. Optional: install as a global command

```bash
sudo install -m 755 ./mgdb /usr/local/bin/mgdb
hash -r
type -a mgdb
```

The expected command path is `/usr/local/bin/mgdb`. If an old Bash alias redirects `mgdb` to another executable, remove it using `unalias mgdb` and remove its definition from the relevant shell startup file.

To update the installed debugger after editing the source:

```bash
gcc -g main.c debugger.c dwarf_vars.c -o mgdb -lcapstone -ldw -lelf && sudo install -m 755 ./mgdb /usr/local/bin/mgdb
```

## Example debugging session

Create a file named `demo.c`:

```c
#include <stdio.h>

int main(void)
{
    int x = 10;
    int y = 20;
    int sum = x + y;
    printf("x = %d, y = %d, sum = %d\n", x, y, sum);
    return 0;
}
```

Compile the sample target:

```bash
gcc -g -O0 -fno-omit-frame-pointer -no-pie demo.c -o demo
./demo
```

Expected normal program output:

```text
x = 10, y = 20, sum = 30
```

Launch the debugger:

```bash
./mgdb ./demo
```

At the debugger prompt, enter these commands one by one:

```text
tbreak demo.c:7
continue
list
print x
display x
set var x = 50
print x
info locals
info registers
disassemble
info display
continue
quit
```

The temporary breakpoint is placed at the calculation of `sum`, after both integers are initialized. Check the actual source line with `nl -ba demo.c` if the file layout differs.

Expected values when the runtime modification succeeds:

```text
x before modification: 10
x after modification:  50
```

Expected target output:

```text
x = 50, y = 20, sum = 70
```

This illustrates how target-process memory can be changed without changing or recompiling the target's source code. The example is a proposed validation session, not a recorded test result; debugger messages and runtime addresses may vary.

## Command reference

Arguments such as `ADDRESS`, `NUMBER` and `EXPR` are placeholders. Use actual runtime addresses and valid expressions at the current execution point.

| Category | Commands |
| :--- | :--- |
| Execution | `run`, `kill`, `continue`, `step`, `next`, `finish`, `stepi`, `nexti` |
| Breakpoints | `break SYMBOL`, `break 0xADDRESS`, `break FILE:LINE`, `tbreak LOCATION`, `info breakpoints`, `delete NUMBER`, `enable NUMBER`, `disable NUMBER` |
| Variables | `print EXPR`, `info locals`, `info args`, `set var NAME = VALUE` |
| Automatic display | `display EXPR`, `display`, `info display`, `undisplay NUMBER` |
| Registers | `registers`, `info registers`, `set $REG = VALUE` |
| Memory | `memory ADDRESS`, `x ADDRESS`, `x/16xb ADDRESS`, `x/4xw ADDRESS`, `x/4xg ADDRESS`, `x/s ADDRESS` |
| Stack | `bt`, `backtrace`, `frame`, `frame NUMBER`, `up`, `down`, `info frame`, `info stack` |
| Source | `list`, `list FILE:LINE`, `where`, `info source` |
| Disassembly | `disassemble`, `disassemble ADDRESS`, `disassemble ADDRESS COUNT` |
| Symbols | `info functions`, `info symbol ADDRESS`, `loadbias` |
| Session | `help`, `quit` |

Here, TraceCore's `where` and `info source` display the current source location; use `bt` for the actual backtrace. Run `bt` before frame navigation.

Supported expression examples (when the variables exist and are in scope):

```text
print x
print arr[2]
print arr[1][2]
print ptr
print *ptr
print *(ptr+2)
print s.id
print p->id
set var x = 50
set $rax = 100
```

Register reads: RIP, RSP, RBP, RAX, RBX, RCX, RDX, RSI and RDI. Register writes: RAX, RBX, RCX, RDX, RSI and RDI.

### Short aliases

| Alias | Full command | Alias | Full command |
| :--- | :--- | :--- | :--- |
| `b` | `break` | `c` | `continue` |
| `r` | `run` | `s` | `step` |
| `n` | `next` | `si` | `stepi` |
| `ni` | `nexti` | `fin` | `finish` |
| `p` | `print` | `l` | `list` |
| `d` | `delete` | `i b` | `info breakpoints` |
| `i r` | `info registers` | `i lo` | `info locals` |
| `i args` | `info args` | `disas` | `disassemble` |
| `f` | `frame` | `disp` | `display` |
| `undisp` | `undisplay` | `i disp` | `info display` |
| `tb` | `tbreak` | `h` | `help` |
| `q` | `quit` | | |

## TraceCore vs GNU GDB

TraceCore covers the four broad debugging tasks: launching programs, controlling execution, examining runtime state and modifying runtime state. GNU GDB provides much more extensive implementations of these tasks.

| Capability | TraceCore | GNU GDB |
| :--- | :--- | :--- |
| Program execution and restart | Implemented | Extensive |
| Software and temporary breakpoints | Implemented | Extensive |
| Breakpoint hit counters | Implemented | Yes |
| Source and instruction stepping | Basic | Advanced |
| C variable and expression inspection | Selected types and expressions | Extensive language support |
| Runtime variable modification | Ordinary signed, memory-resident integers | Extensive |
| Automatic expression display | Up to 16 entries | Extensive |
| Register access | 9 readable / 6 writable | Target-specific register sets |
| Memory examination | Selected hexadecimal and string formats | Extensive |
| Stack unwinding and navigation | Frame-pointer based; frame information | Advanced, full frame contexts |
| ELF and DWARF support | Selected symbols, types and location operations | Extensive |
| Conditional breakpoints and watchpoints | Not implemented | Yes, target-dependent hardware support |
| Attach / detach | Not implemented | Yes |
| Multithreaded and multiprocess debugging | Not implemented | Yes |
| Core dump analysis and reverse debugging | Not implemented | Supported |
| Remote debugging | Not implemented | Yes |
| Supported architectures | Linux x86-64 only | Multiple targets |
| Scripting and IDE interfaces | Not implemented | Python, GDB/MI and other interfaces |

Matching a command name does not imply complete compatibility with GNU GDB. No overall percentage of GDB feature or source-code coverage is claimed.

## Development highlights

Eight enhancements added to the original tracing engine:

1. Short command alias expansion.
2. Runtime integer variable modification.
3. Automatic expression display and removal.
4. One-shot temporary breakpoints.
5. Stack frame navigation.
6. Breakpoint hit counting.
7. Active-target restart and termination.
8. Runtime CPU register modification.

The original five-file implementation contained 5,488 physical source lines. The reviewed final source contains 6,138 lines, a net increase of 650 lines (11.84%). This includes comments and formatting.

## Limitations and testing

- Best suited to unoptimized native C executables built with `-g -O0 -fno-omit-frame-pointer`. For initial tests, use `-no-pie`.
- Application-level variable lookup relies on supported DWARF location operations and frame conventions. Arbitrary expressions, complete floating-point decoding and optimized code are not fully supported.
- Frame selection reports frame information; variable inspection still uses the live stopped CPU context.
- Source stepping temporarily removes software breakpoints. Breakpoint hit handling and signal delivery are simplified.
- Source-line and raw-address breakpoints may become stale across restarts of PIE binaries; symbol breakpoints are re-resolved.
- Breakpoint IDs are list positions and may change after deletion. The `help` menu does not list every accepted form.
- Register writes are intentionally restricted to six general-purpose registers. Writing registers or variables can change target behaviour; use disposable test programs.

The following is a practical regression checklist (not claimed as passed):

- [ ] Confirm compilation and target launch.
- [ ] Verify function, address, source-line and temporary breakpoints.
- [ ] Check breakpoint hit counts, deletion, enabling and disabling.
- [ ] Test execution control, source listing and instruction stepping.
- [ ] Inspect values, arrays, pointers, structures and arguments.
- [ ] Confirm integer updates, register updates and automatic display.
- [ ] Check memory formats, disassembly and stack navigation.
- [ ] Test kill, restart, abnormal termination and invalid commands.

## Future scope

| Priority | Proposed improvement |
| :--- | :--- |
| Reliability | Automated regression tests, stable breakpoint IDs, correct signal forwarding, robust breakpoint reinsertion and PIE restart handling |
| Data and stack | Full frame-aware variable lookup, better floating-point/type decoding, broader DWARF expression evaluation and stack unwinding |
| Debugging features | Conditional breakpoints, software/hardware watchpoints, hardware breakpoints and process attachment/detachment |
| Linux internals | Multithreaded debugging, syscall tracing and core dump inspection |
| Embedded development | ARM support, architecture-independent register and breakpoint abstractions, remote debugging and compatible JTAG/SWD integration |
| Developer experience | Command history, completion and a machine-readable interface for IDE integration |

## Learning outcomes

The project applies C programming, pointers, dynamic linked lists, bit masking, POSIX process management, signal handling, CPU registers, memory organisation, ELF, DWARF and instruction decoding to a practical debugging tool.

## References and development note

- [GNU GDB documentation](https://sourceware.org/gdb/current/onlinedocs/gdb.html/index.html) — reference for debugging concepts and command behaviour.
- [Linux ptrace manual](https://man7.org/linux/man-pages/man2/ptrace.2.html) — process tracing interface.
- [DWARF debugging standard](https://dwarfstd.org/) — debugging metadata.
- [Capstone disassembly framework](https://www.capstone-engine.org/) — instruction decoding.
- [elfutils](https://sourceware.org/elfutils/) — ELF and DWARF tooling.

TraceCore is an educational project by [Muppuri Chandu](https://github.com/Muppuri-Chandu). Its design and implementation were developed with extensive AI assistance. It is an independently presented learning project inspired by GNU GDB, not an official GNU GDB distribution or extension.
