#ifndef DWARF_VARS_H
#define DWARF_VARS_H
#include <sys/types.h>

void dwarf_show_variables(const char *program, pid_t pid, int show_arguments);
void dwarf_print_expression(const char *program, pid_t pid, const char *expression);
void dwarf_set_variable(const char *program,
                        pid_t pid,
                        const char *expression);
#endif
