
#include <stdio.h>
#include "debugger.h"

int main(int argc, char *argv[])
{
    if (argc < 2) {
        printf("Usage: ./mini_gdb <program> [arguments...]\n");
        return 1;
    }

    start_debugger(argv[1], &argv[1]);

    return 0;
}
