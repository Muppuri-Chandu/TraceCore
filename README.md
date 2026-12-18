# TraceCore — GDB-Inspired Linux Debugger

TraceCore is a custom command-line debugger developed in C for Linux x86-64. Inspired by GDB, it uses Linux `ptrace`, ELF symbols, DWARF debug information and Capstone to inspect and control running programs.

## Features

- Software breakpoints and execution control
- Source-level and instruction-level stepping
- CPU register and memory inspection
- Assembly disassembly and stack backtrace
- Local variable, function argument and expression inspection

## Build and Run

Use Linux or WSL Ubuntu (x86-64).

Install dependencies:

```bash
sudo apt update
sudo apt install build-essential libcapstone-dev libdw-dev libelf-dev binutils
```

Clone and compile:

```bash
git clone https://github.com/Muppuri-Chandu/TraceCore.git
cd TraceCore
gcc -g main.c debugger.c dwarf_vars.c -o tracecore -lcapstone -ldw -lelf
```

Create a sample program named `sample.c`:

```c
#include <stdio.h>

int main(void)
{
    int a = 10, b = 20;
    int sum = a + b;
    printf("Sum = %d\n", sum);
    return 0;
}
```

Compile the target with debugging information and launch TraceCore:

```bash
gcc -g -O0 -fno-omit-frame-pointer sample.c -o sample
./tracecore ./sample
```

## Example Debugging Session

Enter these commands at the debugger prompt:

```text
MiniGDB> break main
MiniGDB> continue
MiniGDB> break sample.c:7
MiniGDB> continue
MiniGDB> print sum
MiniGDB> info locals
MiniGDB> continue
MiniGDB> quit
```

The expected value of `sum` at the second breakpoint is `30`. After continuing, the target program prints:

```text
Sum = 30
```

The original implementation uses the `MiniGDB>` prompt. Runtime addresses and debugger messages may vary. This example is illustrative and has not been runtime-tested here.

## Common Commands

| Command | Description |
|---|---|
| `break main` | Set a function breakpoint |
| `continue` | Resume execution |
| `step` / `next` | Source-level stepping |
| `stepi` | Execute one machine instruction |
| `info registers` | Display CPU registers |
| `info locals` | Display local variables |
| `print sum` | Inspect a variable |
| `disassemble` | Display assembly instructions |
| `bt` | Display stack backtrace |
| `help` | List available commands |
| `quit` | Exit the debugger |

## Technologies

C · Linux System Programming · ptrace · ELF · DWARF · Capstone
