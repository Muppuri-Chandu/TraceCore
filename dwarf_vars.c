#define _GNU_SOURCE
#include <ctype.h>
#include "dwarf_vars.h"
#include <dwarf.h>
#include <elfutils/libdw.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

extern int get_load_bias(pid_t pid, unsigned long long *load_bias);
static int print_struct_value_depth(pid_t pid,
                                    Dwarf_Die *struct_type,
                                    unsigned long long address,
                                    unsigned depth);

static int print_struct_value(pid_t pid,
                              Dwarf_Die *type,
                              unsigned long long address);
typedef struct {
    Dwarf_Die die;
    Dwarf_Die type;
    char name[256];
    int is_address;
    unsigned long long value;
    unsigned long long address;
    size_t size;
    int is_signed;
    int is_pointer;
    int is_array;
} Var;
static void print_value(const Var *v,
                        unsigned long long value);
static int read_tracee(pid_t pid, unsigned long long addr,
                       void *out, size_t size)
{
    unsigned char *dst = out;
    size_t done = 0;
    while (done < size) {
        unsigned long long at = addr + done;
        unsigned long long aligned = at & ~(unsigned long long)(sizeof(long)-1);
        size_t off = (size_t)(at - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, 0);
        if (word == -1 && errno) return -1;
        size_t n = sizeof(long) - off;
        if (n > size - done) n = size - done;
        memcpy(dst + done, (unsigned char *)&word + off, n);
        done += n;
    }
    return 0;
}

static unsigned long long get_reg(const struct user_regs_struct *r, unsigned n)
{
    switch (n) {
    case 0: return r->rax; case 1: return r->rdx;
    case 2: return r->rcx; case 3: return r->rbx;
    case 4: return r->rsi; case 5: return r->rdi;
    case 6: return r->rbp; case 7: return r->rsp;
    case 8: return r->r8; case 9: return r->r9;
    case 10: return r->r10; case 11: return r->r11;
    case 12: return r->r12; case 13: return r->r13;
    case 14: return r->r14; case 15: return r->r15;
    case 16: return r->rip; default: return 0;
    }
}

static int type_info(Dwarf_Die *die, Dwarf_Die *resolved,
                     size_t *size, int *is_signed,
                     int *is_pointer, int *is_array)
{
    Dwarf_Die cur = *die;
    for (int depth = 0; depth < 16; ++depth) {
        int tag = dwarf_tag(&cur);
        if (tag == DW_TAG_typedef || tag == DW_TAG_const_type ||
            tag == DW_TAG_volatile_type || tag == DW_TAG_restrict_type) {
            Dwarf_Attribute a;
            Dwarf_Die next;
            if (!dwarf_attr(&cur, DW_AT_type, &a) ||
                !dwarf_formref_die(&a, &next)) break;
            cur = next;
            continue;
        }
        *resolved = cur;
        *is_pointer = (tag == DW_TAG_pointer_type);
        *is_array = (tag == DW_TAG_array_type);
        *is_signed = 0;
        *size = sizeof(unsigned long long);
Dwarf_Attribute a;
Dwarf_Word v;

	if (dwarf_attr(&cur, DW_AT_byte_size, &a) &&
    dwarf_formudata(&a, &v) == 0 &&
    v > 0 && v <= SIZE_MAX)
{
    *size = (size_t)v;
}
        if (tag == DW_TAG_base_type &&
            dwarf_attr(&cur, DW_AT_encoding, &a) &&
            dwarf_formudata(&a, &v) == 0 &&
            (v == DW_ATE_signed || v == DW_ATE_signed_char))
            *is_signed = 1;
        return 0;
    }
    return -1;
}
typedef struct {
    Dwarf_Die element_type;
    Dwarf_Die resolved_type;

    size_t element_size;
    int is_signed;
    int is_pointer;

    unsigned dimensions;
    unsigned long long counts[16];
    long long lowers[16];
} ArrayInfo;

static int get_array_info(Dwarf_Die *array_type, ArrayInfo *info)
{
    memset(info, 0, sizeof(*info));

    Dwarf_Attribute attr;

    /* Get the base element type. */
    if (!dwarf_attr(array_type, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &info->element_type))
        return -1;

    int is_array;

    if (type_info(&info->element_type,
                  &info->resolved_type,
                  &info->element_size,
                  &info->is_signed,
                  &info->is_pointer,
                  &is_array) == -1 ||
        info->element_size == 0)
        return -1;

    Dwarf_Die subrange;

    if (dwarf_child(array_type, &subrange) != 0)
        return -1;

    do {
        if (dwarf_tag(&subrange) == DW_TAG_subrange_type) {

            unsigned dimension = info->dimensions;

            if (dimension >= 16)
                return -1;

            Dwarf_Word value;
            Dwarf_Attribute bound_attr;

            info->lowers[dimension] = 0;
            info->counts[dimension] = 0;

            /* Read lower bound. */
            if (dwarf_attr(&subrange, DW_AT_lower_bound,
                           &bound_attr) &&
                dwarf_formudata(&bound_attr, &value) == 0) {

                info->lowers[dimension] = (long long)value;
            }

            /* Read element count or calculate it from upper bound. */
            if (dwarf_attr(&subrange, DW_AT_count,
                           &bound_attr) &&
                dwarf_formudata(&bound_attr, &value) == 0) {

                info->counts[dimension] = value;

            } else if (dwarf_attr(&subrange, DW_AT_upper_bound,
                                  &bound_attr) &&
                       dwarf_formudata(&bound_attr, &value) == 0) {

                if ((long long)value < info->lowers[dimension])
                    return -1;

                info->counts[dimension] =
                    (unsigned long long)
                    ((long long)value -
                     info->lowers[dimension] + 1);
            }

            if (info->counts[dimension] == 0)
                return -1;

            info->dimensions++;
        }

        Dwarf_Die sibling;

        if (dwarf_siblingof(&subrange, &sibling) != 0)
            break;

        subrange = sibling;

    } while (1);

    return info->dimensions > 0 ? 0 : -1;
}

static int eval_location(pid_t pid, Dwarf_Die *var_die,
                         Dwarf_Addr pc, unsigned long long bias,
                         const struct user_regs_struct *regs,
                         Var *out)
{
    Dwarf_Attribute attr;
    if (!dwarf_attr(var_die, DW_AT_location, &attr)) return -1;
    Dwarf_Op *ops = NULL;
    size_t nops = 0;
    Dwarf_Op *lists[4];
    size_t lens[4];
    int nloc = dwarf_getlocation_addr(&attr, pc, lists, lens, 4);
    if (nloc > 0) { ops = lists[0]; nops = lens[0]; }
    else if (nloc == 0 && dwarf_getlocation(&attr, &ops, &nops) != 0)
        return -1;
    else if (nloc < 0 && dwarf_getlocation(&attr, &ops, &nops) != 0)
        return -1;
    if (!ops || nops == 0) return -1;

    Dwarf_Op *op = &ops[nops - 1];
    unsigned long long base = 0;
    switch (op->atom) {
    case DW_OP_fbreg:
        /* Supported initial frame model: conventional x86-64 RBP frame. */
        out->address = (unsigned long long)((long long)regs->rbp + 16 +
                                            (long long)op->number);
        out->is_address = 1;
        break;
    case DW_OP_breg0: case DW_OP_breg1: case DW_OP_breg2:
    case DW_OP_breg3: case DW_OP_breg4: case DW_OP_breg5:
    case DW_OP_breg6: case DW_OP_breg7: case DW_OP_breg8:
    case DW_OP_breg9: case DW_OP_breg10: case DW_OP_breg11:
    case DW_OP_breg12: case DW_OP_breg13: case DW_OP_breg14:
    case DW_OP_breg15:
        base = get_reg(regs, op->atom - DW_OP_breg0);
        out->address = (unsigned long long)((long long)base + (long long)op->number);
        out->is_address = 1;
        break;
    case DW_OP_addr:
        out->address = (unsigned long long)op->number + bias;
        out->is_address = 1;
        break;
    case DW_OP_reg0: case DW_OP_reg1: case DW_OP_reg2:
    case DW_OP_reg3: case DW_OP_reg4: case DW_OP_reg5:
    case DW_OP_reg6: case DW_OP_reg7: case DW_OP_reg8:
    case DW_OP_reg9: case DW_OP_reg10: case DW_OP_reg11:
    case DW_OP_reg12: case DW_OP_reg13: case DW_OP_reg14:
    case DW_OP_reg15: case DW_OP_reg16:
        out->value = get_reg(regs, op->atom - DW_OP_reg0);
        out->is_address = 0;
        break;
    default:
        return -1;
    }
    if (out->is_address) {
        unsigned long long v = 0;
        size_t n = out->size > sizeof(v) ? sizeof(v) : out->size;
        if (read_tracee(pid, out->address, &v, n) == -1) return -1;
        out->value = v;
    }
    return 0;
}

static int make_var(pid_t pid, Dwarf_Die *die, Dwarf_Addr pc,
                    unsigned long long bias,
                    const struct user_regs_struct *regs, Var *v)
{
    memset(v, 0, sizeof(*v));
    v->die = *die;
    const char *name = dwarf_diename(die);
    if (!name) return -1;
    snprintf(v->name, sizeof(v->name), "%s", name);
    Dwarf_Attribute ta;
    Dwarf_Die td;
    if (!dwarf_attr(die, DW_AT_type, &ta) || !dwarf_formref_die(&ta, &td))
        return -1;
    if (type_info(&td, &v->type, &v->size, &v->is_signed,
                  &v->is_pointer, &v->is_array) == -1) return -1;
    return eval_location(pid, die, pc, bias, regs, v);
}

static int find_context(const char *program, pid_t pid, int *fd_out,
                        Dwarf **dbg_out, Dwarf_Die *cu_out,
                        Dwarf_Die **scopes_out, int *scope_count_out,
                        Dwarf_Addr *pc_out, unsigned long long *bias_out,
                        struct user_regs_struct *regs_out)
{
    (void)program;
    if (ptrace(PTRACE_GETREGS, pid, 0, regs_out) == -1) return -1;
    unsigned long long bias = 0;
    if (get_load_bias(pid, &bias) == -1) return -1;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    int fd = open(path, O_RDONLY);
    if (fd == -1) return -1;
    Dwarf *dbg = dwarf_begin(fd, DWARF_C_READ);
    if (!dbg) { close(fd); return -1; }
    Dwarf_Addr pc = regs_out->rip - bias;
    Dwarf_CU *cu = NULL, *next = NULL;
    Dwarf_Die cudie;
    int found = 0;
    while (dwarf_get_units(dbg, cu, &next, NULL, NULL, &cudie, NULL) == 0) {
        if (dwarf_haspc(&cudie, pc) == 1) { found = 1; break; }
        cu = next;
    }
    if (!found) { dwarf_end(dbg); close(fd); return -1; }
    Dwarf_Die *scopes = NULL;
    int count = dwarf_getscopes(&cudie, pc, &scopes);
    if (count <= 0) { dwarf_end(dbg); close(fd); return -1; }
    *fd_out = fd; *dbg_out = dbg; *cu_out = cudie;
    *scopes_out = scopes; *scope_count_out = count;
    *pc_out = pc; *bias_out = bias;
    return 0;
}

static void close_context(int fd, Dwarf *dbg, Dwarf_Die *scopes)
{
    free(scopes);
    dwarf_end(dbg);
    close(fd);
}

static int get_array_dimension(Dwarf_Die *array_type,
                               Dwarf_Die *element_type,
                               long long *lower,
                               unsigned long long *count,
                               unsigned long long *stride)
{
    Dwarf_Attribute attr;
    Dwarf_Die subrange;

    int tag = dwarf_tag(array_type);

    if (tag != DW_TAG_array_type) {
        printf("[DEBUG] Expected array type, got tag=%d\n", tag);
        return -1;
    }

    /* Resolve element type. */
    if (!dwarf_attr(array_type, DW_AT_type, &attr)) {
        printf("[DEBUG] DW_AT_type missing.\n");
        return -1;
    }

    if (!dwarf_formref_die(&attr, element_type)) {
        printf("[DEBUG] Cannot resolve element DIE.\n");
        return -1;
    }

    printf("[DEBUG] Array element tag = %d\n",
           dwarf_tag(element_type));

    /* Determine element size. */
    Dwarf_Word element_size = 0;

    if (dwarf_aggregate_size(element_type, &element_size) != 0) {
        printf("[DEBUG] dwarf_aggregate_size failed.\n");
        return -1;
    }

    printf("[DEBUG] Element size = %llu\n",
           (unsigned long long)element_size);

    if (element_size == 0)
        return -1;

    *stride = element_size;
    *lower = 0;
    *count = 0;

    /* Find subrange. */
    if (dwarf_child(array_type, &subrange) != 0) {
        printf("[DEBUG] No array child DIE.\n");
        return -1;
    }

    do {
        int child_tag = dwarf_tag(&subrange);

        printf("[DEBUG] Child tag = %d\n", child_tag);

        if (child_tag == DW_TAG_subrange_type) {

            Dwarf_Attribute bound_attr;
            Dwarf_Word value;

            if (dwarf_attr(&subrange, DW_AT_lower_bound,
                           &bound_attr)) {
                if (dwarf_formudata(&bound_attr, &value) == 0)
                    *lower = (long long)value;
            }

            if (dwarf_attr(&subrange, DW_AT_count,
                           &bound_attr) &&
                dwarf_formudata(&bound_attr, &value) == 0) {

                *count = value;
                printf("[DEBUG] Count = %llu\n",
                       (unsigned long long)value);
                return 0;
            }

            if (dwarf_attr(&subrange, DW_AT_upper_bound,
                           &bound_attr) &&
                dwarf_formudata(&bound_attr, &value) == 0) {

                if ((long long)value < *lower)
                    return -1;

                *count = (unsigned long long)
                         ((long long)value - *lower + 1);

                printf("[DEBUG] Upper bound = %llu, count = %llu\n",
                       (unsigned long long)value, *count);

                return 0;
            }

            printf("[DEBUG] Subrange found, but no usable bounds.\n");
            return -1;
        }

        Dwarf_Die sibling;

        if (dwarf_siblingof(&subrange, &sibling) != 0)
            break;

        subrange = sibling;

    } while (1);

    printf("[DEBUG] Subrange not found.\n");
    return -1;
}

/*
 * Resolve an expression's array indices.
 *
 * Example:
 *   indices = "[1][2]"
 *
 * Returns the final element's type and address.
 */
static int resolve_array_indices(Dwarf_Die *array_type,
                                 unsigned long long base_address,
                                 const char *indices,
                                 unsigned long long *final_address,
                                 Dwarf_Die *final_type)
{
    ArrayInfo info;

    if (get_array_info(array_type, &info) == -1)
        return -1;

    const char *p = indices;

    unsigned long long total_offset = 0;
    unsigned dimension = 0;

    while (*p) {

        if (*p != '[' || dimension >= info.dimensions)
            return -1;

        char *end;

        long long index = strtoll(p + 1, &end, 10);

        if (end == p + 1 || *end != ']' || index < 0)
            return -1;

        if (index < info.lowers[dimension] ||
            (unsigned long long)
            (index - info.lowers[dimension]) >=
            info.counts[dimension]) {

            printf("MiniGDB: Array index %lld is out of bounds.\n",
                   index);
            return -1;
        }

        unsigned long long stride = info.element_size;

        for (unsigned i = dimension + 1;
             i < info.dimensions; i++) {

            if (info.counts[i] > ULLONG_MAX / stride)
                return -1;

            stride *= info.counts[i];
        }

        unsigned long long offset =
            (unsigned long long)
            (index - info.lowers[dimension]);

        if (offset > ULLONG_MAX / stride)
            return -1;

        offset *= stride;

        if (offset > ULLONG_MAX - total_offset)
            return -1;

        total_offset += offset;

        dimension++;
        p = end + 1;
    }

    if (dimension != info.dimensions) {
        printf("MiniGDB: Incorrect number of array indices.\n");
        return -1;
    }

    if (total_offset > ULLONG_MAX - base_address)
        return -1;

    *final_address = base_address + total_offset;
    *final_type = info.resolved_type;

    return 0;
}


static int print_array_recursive(pid_t pid,
                                 ArrayInfo *info,
                                 unsigned long long address,
                                 unsigned dimension)
{
    if (dimension >= info->dimensions)
        return -1;

    unsigned long long stride = info->element_size;

    /* Calculate the size of one element at this dimension. */
    for (unsigned i = dimension + 1;
         i < info->dimensions; i++) {

        if (info->counts[i] > ULLONG_MAX / stride)
            return -1;

        stride *= info->counts[i];
    }

    unsigned long long count = info->counts[dimension];

    /* Limit output to avoid excessively large arrays. */
    if (count > 4096)
        return -1;

    printf("{");

    for (unsigned long long i = 0; i < count; i++) {

        if (i > 0)
            printf(", ");

        if (i > ULLONG_MAX / stride)
            return -1;

        unsigned long long offset = i * stride;

        if (offset > ULLONG_MAX - address)
            return -1;

        unsigned long long element_address = address + offset;

        if (dimension + 1 < info->dimensions) {

            if (print_array_recursive(pid, info,
                                      element_address,
                                      dimension + 1) == -1)
                return -1;


		        } else {

            int tag = dwarf_tag(&info->resolved_type);

            if (tag == DW_TAG_structure_type ||
                tag == DW_TAG_union_type) {

                if (print_struct_value_depth(
                        pid, &info->resolved_type,
                        element_address, 1) == -1)
                    return -1;

            } else {

                if (info->element_size == 0 ||
                    info->element_size > 8)
                    return -1;

                unsigned long long value = 0;

                if (read_tracee(pid, element_address,
                                &value, info->element_size) == -1)
                    return -1;

                Var element;
                memset(&element, 0, sizeof(element));

                element.size = info->element_size;
                element.is_signed = info->is_signed;
                element.is_pointer = info->is_pointer;

                print_value(&element, value);
            }
        }

    }

    printf("}");

    return 0;
}


static int print_array_expression(pid_t pid,
                                  Dwarf_Die *array_type,
                                  unsigned long long base_address,
                                  const char *indices)
{
    ArrayInfo info;

    if (get_array_info(array_type, &info) == -1)
        return -1;

    const char *p = indices;
    unsigned dimension = 0;

    unsigned long long address = base_address;

    while (*p) {

        if (*p != '[' || dimension >= info.dimensions)
            return -1;

        char *end;
        long long index = strtoll(p + 1, &end, 10);

        if (end == p + 1 || *end != ']' || index < 0)
            return -1;

        if (index < info.lowers[dimension] ||
            (unsigned long long)(index - info.lowers[dimension]) >=
            info.counts[dimension]) {

            printf("MiniGDB: Array index %lld is out of bounds.\n",
                   index);
            return -1;
        }

        unsigned long long stride = info.element_size;

        for (unsigned i = dimension + 1;
             i < info.dimensions; i++) {

            if (info.counts[i] > ULLONG_MAX / stride)
                return -1;

            stride *= info.counts[i];
        }

        unsigned long long offset =
            (unsigned long long)(index - info.lowers[dimension]);

        if (offset > ULLONG_MAX / stride)
            return -1;

        offset *= stride;

        if (offset > ULLONG_MAX - address)
            return -1;

        address += offset;

        dimension++;
        p = end + 1;
    }

    if (dimension == 0)
        return -1;

    /* All dimensions were indexed: print one scalar. */
    if (dimension == info.dimensions) {

        unsigned long long value = 0;

        if (read_tracee(pid, address, &value,
                        info.element_size) == -1)
            return -1;

        Var element;
        memset(&element, 0, sizeof(element));

        element.size = info.element_size;
        element.is_signed = info.is_signed;
        element.is_pointer = info.is_pointer;

        print_value(&element, value);
        printf(" (at 0x%llx)", address);

        return 0;
    }

    /* Some dimensions remain: print the remaining array. */
    return print_array_recursive(pid, &info, address, dimension);
}


static int print_pointer_array_expression(pid_t pid,
                                          Dwarf_Die *target_array,
                                          unsigned long long pointer_address,
                                          const char *indices)
{
    ArrayInfo info;

    if (get_array_info(target_array, &info) == -1)
        return -1;

    /* The first index belongs to the pointer. */
    if (*indices != '[')
        return -1;

    char *end;
    long long index = strtoll(indices + 1, &end, 10);

    if (end == indices + 1 || *end != ']' || index < 0)
        return -1;

    /* Calculate the size of one complete pointed-to array. */
    unsigned long long row_size = info.element_size;

    for (unsigned i = 0; i < info.dimensions; i++) {

        if (info.counts[i] > ULLONG_MAX / row_size)
            return -1;

        row_size *= info.counts[i];
    }

    unsigned long long offset = (unsigned long long)index;

    if (offset > ULLONG_MAX / row_size)
        return -1;

    offset *= row_size;

    if (offset > ULLONG_MAX - pointer_address)
        return -1;

    unsigned long long row_address = pointer_address + offset;

    /* Remaining indices apply to the pointed-to array. */
    const char *remaining_indices = end + 1;

    if (*remaining_indices == '\0') {

        return print_array_recursive(pid, &info,
                                      row_address, 0);
    }

    return print_array_expression(pid, target_array,
                                  row_address,
                                  remaining_indices);
}


static int print_pointer_arithmetic(pid_t pid,
                                    Dwarf_Die *pointer_type,
                                    unsigned long long pointer_value,
                                    long long index)
{
    Dwarf_Attribute attr;
    Dwarf_Die target;

    if (pointer_value == 0 ||
        !dwarf_attr(pointer_type, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &target)) {
        return -1;
    }

    Dwarf_Die resolved;
    size_t target_size;
    int sign, is_pointer, is_array;

    if (type_info(&target, &resolved, &target_size,
                  &sign, &is_pointer, &is_array) == -1) {
        return -1;
    }

    if (target_size == 0 ||
        (index > 0 &&
         (unsigned long long)index >
         ULLONG_MAX / target_size)) {
        return -1;
    }
printf("\n[DEBUG] target tag = %d\n", dwarf_tag(&resolved));
printf("[DEBUG] target_size = %zu\n", target_size);
printf("[DEBUG] is_array = %d\n", is_array);
printf("[DEBUG] pointer_value = 0x%llx\n", pointer_value);
	unsigned long long element_size = target_size;

/* For pointer-to-array, use the complete array size. */
if (is_array) {
    ArrayInfo info;

    if (get_array_info(&resolved, &info) == -1)
        return -1;

    element_size = info.element_size;

    for (unsigned i = 0; i < info.dimensions; i++) {
        if (info.counts[i] > ULLONG_MAX / element_size)
            return -1;

        element_size *= info.counts[i];
    }
}
if (element_size == 0)
    return -1;

/* Safely calculate the absolute index. */
unsigned long long magnitude;

if (index < 0) {
    magnitude = (unsigned long long)(-(index + 1)) + 1;
} else {
    magnitude = (unsigned long long)index;
}

/* Check multiplication overflow. */
if (magnitude > ULLONG_MAX / element_size)
    return -1;

unsigned long long offset = magnitude * element_size;

unsigned long long address;

/* Apply positive or negative pointer offset. */
if (index < 0) {

    if (offset > pointer_value)
        return -1;

    address = pointer_value - offset;

} else {

    if (offset > ULLONG_MAX - pointer_value)
        return -1;

    address = pointer_value + offset;
}
printf("[DEBUG] element_size = %llu\n", element_size);
printf("[DEBUG] offset = %llu\n", offset);
printf("[DEBUG] calculated address = 0x%llx\n", address);
    int tag = dwarf_tag(&resolved);

    if (tag == DW_TAG_array_type) {
        ArrayInfo info;

        if (get_array_info(&resolved, &info) == -1)
            return -1;

        return print_array_recursive(pid, &info, address, 0);
    }

    if (tag == DW_TAG_structure_type ||
        tag == DW_TAG_union_type) {
        return print_struct_value(pid, &resolved, address);
    }

    if (target_size > 8)
        return -1;

    unsigned long long value = 0;

    if (read_tracee(pid, address, &value, target_size) == -1)
        return -1;

    Var v = {0};
    v.size = target_size;
    v.is_signed = sign;
    v.is_pointer = is_pointer;

    print_value(&v, value);
    printf(" (at 0x%llx)", address);

    return 0;
}



static int print_nested_pointer_arithmetic(
    pid_t pid,
    Dwarf_Die *pointer_type,
    unsigned long long pointer_value,
    long long outer_index,
    long long inner_index)
{
    if (pointer_value == 0 ||
        outer_index < 0 || inner_index < 0)
        return -1;

    Dwarf_Attribute attr;
    Dwarf_Die target;

    if (!dwarf_attr(pointer_type, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &target))
        return -1;

    Dwarf_Die resolved;
    size_t target_size;
    int sign, is_pointer, is_array;

    if (type_info(&target, &resolved, &target_size,
                  &sign, &is_pointer, &is_array) == -1 ||
        target_size == 0)
        return -1;

    /*
     * CASE 1: Pointer to array
     * Example: int (*ptr)[3]
     */
    if (is_array) {
        ArrayInfo info;

        if (get_array_info(&resolved, &info) == -1)
            return -1;

        unsigned long long row_size = info.element_size;

        for (unsigned i = 0; i < info.dimensions; i++) {
            if (row_size == 0 ||
                info.counts[i] > ULLONG_MAX / row_size)
                return -1;

            row_size *= info.counts[i];
        }

        if (row_size == 0 ||
            (unsigned long long)outer_index >
                ULLONG_MAX / row_size)
            return -1;

        unsigned long long outer_offset =
            (unsigned long long)outer_index * row_size;

        if (outer_offset > ULLONG_MAX - pointer_value)
            return -1;

        unsigned long long row_address =
            pointer_value + outer_offset;

        if ((unsigned long long)inner_index >= info.counts[0] ||
            (unsigned long long)inner_index >
                ULLONG_MAX / info.element_size)
            return -1;

        unsigned long long inner_offset =
            (unsigned long long)inner_index * info.element_size;

        if (inner_offset > ULLONG_MAX - row_address)
            return -1;

        unsigned long long address =
            row_address + inner_offset;

        if (info.element_size > 8)
            return -1;

        unsigned long long value = 0;

        if (read_tracee(pid, address, &value,
                        info.element_size) == -1)
            return -1;

        Var v = {0};
        v.size = info.element_size;
        v.is_signed = info.is_signed;
        v.is_pointer = info.is_pointer;

        print_value(&v, value);
        printf(" (at 0x%llx)", address);

        return 0;
    }

    /*
     * CASE 2: Pointer to pointer
     * Example: int **dp
     */

    if (!is_pointer || dwarf_tag(&resolved) != DW_TAG_pointer_type)
        return -1;

    /* Calculate the address of dp[outer_index]. */
    if ((unsigned long long)outer_index >
        ULLONG_MAX / target_size)
        return -1;

    unsigned long long outer_offset =
        (unsigned long long)outer_index * target_size;

    if (outer_offset > ULLONG_MAX - pointer_value)
        return -1;

    unsigned long long pointer_address =
        pointer_value + outer_offset;

    /* Read the inner pointer value. */
    unsigned long long inner_pointer = 0;

    if (target_size > sizeof(inner_pointer) ||
        read_tracee(pid, pointer_address, &inner_pointer,
                    target_size) == -1 ||
        inner_pointer == 0)
        return -1;

    /* Resolve the type pointed to by the inner pointer. */
    Dwarf_Attribute inner_attr;
    Dwarf_Die inner_target;

    if (!dwarf_attr(&resolved, DW_AT_type, &inner_attr) ||
        !dwarf_formref_die(&inner_attr, &inner_target))
        return -1;

    Dwarf_Die inner_resolved;
    size_t element_size;
    int element_sign, element_pointer, element_array;

    if (type_info(&inner_target, &inner_resolved,
                  &element_size, &element_sign,
                  &element_pointer, &element_array) == -1 ||
        element_size == 0 || element_size > 8 ||
        element_array)
        return -1;

    /* Calculate the address of the final element. */
    if ((unsigned long long)inner_index >
        ULLONG_MAX / element_size)
        return -1;

    unsigned long long inner_offset =
        (unsigned long long)inner_index * element_size;

    if (inner_offset > ULLONG_MAX - inner_pointer)
        return -1;

    unsigned long long address =
        inner_pointer + inner_offset;

    unsigned long long value = 0;

    if (read_tracee(pid, address, &value, element_size) == -1)
        return -1;

    Var v = {0};
    v.size = element_size;
    v.is_signed = element_sign;
    v.is_pointer = element_pointer;

    print_value(&v, value);
    printf(" (at 0x%llx)", address);

    return 0;
}


static void print_value(const Var *v, unsigned long long value)
{
    if (v->is_pointer) printf("0x%llx", value);
    else if (v->is_signed && v->size > 0 && v->size < 8) {
        unsigned bits = (unsigned)(v->size * 8);
        long long signed_value = (long long)(value << (64 - bits)) >> (64 - bits);
        printf("%lld", signed_value);
    } else if (v->is_signed) printf("%lld", (long long)value);
    else printf("%llu (0x%llx)", value, value);
}


/* Get the byte offset of a structure member. */
static int get_member_offset(Dwarf_Die *member,
                             unsigned long long *offset)
{
    Dwarf_Attribute attr;
    Dwarf_Word value;

    if (!dwarf_attr(member, DW_AT_data_member_location, &attr))
        return -1;

    /* Most GCC structure members use a constant offset. */
    if (dwarf_formudata(&attr, &value) == 0) {
        *offset = value;
        return 0;
    }

    /* Also support simple DWARF location expressions. */
    Dwarf_Op *ops = NULL;
    size_t nops = 0;

    if (dwarf_getlocation(&attr, &ops, &nops) != 0 ||
        nops != 1)
        return -1;

    if (ops[0].atom == DW_OP_plus_uconst ||
        ops[0].atom == DW_OP_constu) {
        *offset = ops[0].number;
        return 0;
    }

    if (ops[0].atom >= DW_OP_lit0 &&
        ops[0].atom <= DW_OP_lit31) {
        *offset = ops[0].atom - DW_OP_lit0;
        return 0;
    }

    return -1;
}

/* Find a member by name inside a structure or union. */
static int find_struct_member(Dwarf_Die *struct_type,
                              const char *member_name,
                              Dwarf_Die *member_die,
                              unsigned long long *offset)
{
    Dwarf_Die child;

    if (dwarf_child(struct_type, &child) != 0)
        return -1;

    do {
        if (dwarf_tag(&child) == DW_TAG_member) {
            const char *name = dwarf_diename(&child);

            if (name && strcmp(name, member_name) == 0) {
                if (get_member_offset(&child, offset) == -1)
                    return -1;

                *member_die = child;
                return 0;
            }
        }

        Dwarf_Die sibling;

        if (dwarf_siblingof(&child, &sibling) != 0)
            break;

        child = sibling;

    } while (1);

    return -1;
}

/* Print elements of an array member inside a structure. */
static int print_struct_array(pid_t pid,
                              Dwarf_Die *array_type,
                              unsigned long long address)
{
    ArrayInfo info;

    if (get_array_info(array_type, &info) == -1)
        return -1;

    return print_array_recursive(pid, &info, address, 0);
}


/* Recursive structure printer. */
static int print_struct_value_depth(pid_t pid,
                                    Dwarf_Die *struct_type,
                                    unsigned long long address,
                                    unsigned depth)
{
    if (depth > 16)
        return -1;

    Dwarf_Die child;

    if (dwarf_child(struct_type, &child) != 0)
        return -1;

    printf("{");

    int first = 1;

    do {
        if (dwarf_tag(&child) == DW_TAG_member) {
            const char *name = dwarf_diename(&child);
            Dwarf_Attribute attr;
            Dwarf_Die member_type, resolved;
            unsigned long long offset;
            size_t size;
            int sign, ptr, arr;

            if (name &&
                dwarf_attr(&child, DW_AT_type, &attr) &&
                dwarf_formref_die(&attr, &member_type) &&
                get_member_offset(&child, &offset) == 0 &&
                type_info(&member_type, &resolved, &size,
                          &sign, &ptr, &arr) == 0) {

                if (address > ULLONG_MAX - offset)
                    return -1;

                unsigned long long member_address = address + offset;
                int tag = dwarf_tag(&resolved);

                if (!first)
                    printf(", ");

                printf("%s = ", name);

                if (tag == DW_TAG_structure_type ||
                    tag == DW_TAG_union_type) {

                    if (print_struct_value_depth(
                            pid, &resolved, member_address,
                            depth + 1) == -1)
                        return -1;

		} else if (arr && tag == DW_TAG_array_type) {

    if (print_struct_array(pid, &resolved,
                           member_address) == -1)
        return -1;

} else if (!arr && size > 0 && size <= 8) {

    unsigned long long value = 0;

    if (read_tracee(pid, member_address,
                    &value, size) == -1)
        return -1;

    Var v;
    memset(&v, 0, sizeof(v));

    v.size = size;
    v.is_signed = sign;
    v.is_pointer = ptr;

    print_value(&v, value);

} else {
    printf("<unsupported member type>");
}
                first = 0;
            }
        }

        Dwarf_Die sibling;

        if (dwarf_siblingof(&child, &sibling) != 0)
            break;

        child = sibling;

    } while (1);

    printf("}");
    return 0;
}

/* Public internal wrapper used by existing debugger code. */
static int print_struct_value(pid_t pid,
                              Dwarf_Die *struct_type,
                              unsigned long long address)
{
    return print_struct_value_depth(pid, struct_type, address, 0);
}


static int find_variable(pid_t pid, Dwarf_Die *scopes, int nscopes,
                         Dwarf_Addr pc, unsigned long long bias,
                         const struct user_regs_struct *regs,
                         const char *name, int args_only, Var *found)
{
    for (int s = 0; s < nscopes; ++s) {
        Dwarf_Die child;
        if (dwarf_child(&scopes[s], &child) != 0) continue;
        do {
            int tag = dwarf_tag(&child);
            if ((tag == DW_TAG_variable || tag == DW_TAG_formal_parameter) &&
                (!args_only || tag == DW_TAG_formal_parameter)) {
                const char *n = dwarf_diename(&child);
                if (n && strcmp(n, name) == 0 &&
                    make_var(pid, &child, pc, bias, regs, found) == 0)
                    return 0;
            }
            Dwarf_Die sibling;
            if (dwarf_siblingof(&child, &sibling) != 0) break;
            child = sibling;
        } while (1);
    }
    return -1;
}


/* Handle expressions such as sp->id and s.id. */
static int print_member_expression(const char *program,
                                   pid_t pid,
                                   const char *expression)
{
    const char *arrow = strstr(expression, "->");
    const char *dot = strchr(expression, '.');

    const char *operator_pos = NULL;
    int is_pointer_access = 0;
    size_t operator_length = 1;

    if (arrow && (!dot || arrow < dot)) {
        operator_pos = arrow;
        is_pointer_access = 1;
        operator_length = 2;
    } else if (dot) {
        operator_pos = dot;
    } else {
        return 0;
    }

	
char base_name[256];
char member_name[256];

int dereference_base = 0;
int pointer_arithmetic_base = 0;
long long pointer_index = 0;
size_t base_length = operator_pos - expression;

if (base_length == 0 || base_length >= sizeof(base_name))
    return 0;

snprintf(base_name, sizeof(base_name), "%.*s",
         (int)base_length, expression);

/*
 * Support expressions like:
 * sp[0].id
 * sp[1].matrix[1][2]
 */
char *base_bracket = strchr(base_name, '[');

if (base_bracket != NULL) {

    char *end_bracket = strchr(base_bracket, ']');

    /* Require one complete index at the end of the base. */
    if (end_bracket == NULL || end_bracket[1] != '\0' ||
        strchr(base_bracket + 1, '[') != NULL) {
        return 0;
    }

    char *index_text = base_bracket + 1;

    char *end;
    long long parsed_index = strtoll(index_text, &end, 10);

    if (end == index_text || end != end_bracket ||
        parsed_index < 0) {
        return 0;
    }

    *base_bracket = '\0';

    if (base_name[0] == '\0')
        return 0;

    pointer_index = parsed_index;
    pointer_arithmetic_base = 1;
}
/*
 * Support expressions like:
 * (sp + 1)->id
 * (sp + 1)->matrix[1][2]
 */
if (base_name[0] == '(' &&
    base_name[base_length - 1] == ')') {

    char inner[256];

    size_t inner_length = base_length - 2;

    if (inner_length == 0 || inner_length >= sizeof(inner))
        return 0;

    memcpy(inner, base_name + 1, inner_length);
    inner[inner_length] = '\0';

char *operation = strchr(inner, '+');

if (operation == NULL)
    operation = strchr(inner, '-');

if (operation == NULL)
    return 0;

char operation_char = *operation;

*operation = '\0';

/* Remove whitespace after the pointer name. */
char *index_text = operation + 1;

while (*index_text == ' ')
    index_text++;

/* Remove trailing whitespace from pointer name. */
size_t name_length = strlen(inner);

while (name_length > 0 && inner[name_length - 1] == ' ')
    inner[--name_length] = '\0';

if (name_length == 0 || name_length >= sizeof(base_name))
    return 0;

/* Parse the pointer index. */
char *end;
long long parsed_index = strtoll(index_text, &end, 10);

if (end == index_text || parsed_index < 0)
    return 0;

/* Skip trailing spaces. */
while (*end == ' ')
    end++;

if (*end != '\0')
    return 0;

/* Apply the requested pointer operation. */
pointer_index = (operation_char == '-')
              ? -parsed_index
              : parsed_index;

strcpy(base_name, inner);

pointer_arithmetic_base = 1;
}
/*
 * Support expressions like:
 * (*sp).id
 *
 * Convert the base expression "(*sp)" into "sp".
 */
if (!is_pointer_access &&
    base_length >= 4 &&
    base_name[0] == '(' &&
    base_name[1] == '*' &&
    base_name[base_length - 1] == ')') {

    size_t pointer_length = base_length - 3;

    if (pointer_length == 0)
        return 0;

    memmove(base_name, base_name + 2, pointer_length);
    base_name[pointer_length] = '\0';

    dereference_base = 1;
}

const char *member = operator_pos + operator_length;

if (*member == '\0' ||
    strlen(member) >= sizeof(member_name))
    return 0;

strcpy(member_name, member);

    int fd;
    Dwarf *dbg;
    Dwarf_Die cu, *scopes = NULL;
    int nscopes;
    Dwarf_Addr pc;
    unsigned long long bias;
    struct user_regs_struct regs;

    if (find_context(program, pid, &fd, &dbg, &cu,
                     &scopes, &nscopes, &pc, &bias,
                     &regs) == -1) {
        printf("MiniGDB: Cannot locate DWARF scope.\n");
        return 1;
    }

    Var v;

    if (find_variable(pid, scopes, nscopes, pc, bias,
                      &regs, base_name, 0, &v) == -1) {
        printf("MiniGDB: Variable '%s' not found.\n", base_name);
        close_context(fd, dbg, scopes);
        return 1;
    }

		Dwarf_Die struct_type;
unsigned long long struct_address;

/* Handle array-of-structures expressions:
 * students[0].id
 * students[1].matrix[1][2]
 */
if (pointer_arithmetic_base && v.is_array &&
    !is_pointer_access && !dereference_base) {

    ArrayInfo info;

    if (get_array_info(&v.type, &info) == -1 ||
        info.dimensions != 1) {

        printf("MiniGDB: Cannot resolve structure array.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    int tag = dwarf_tag(&info.resolved_type);

    if (tag != DW_TAG_structure_type &&
        tag != DW_TAG_union_type) {

        printf("MiniGDB: Array element is not a structure.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    if ((unsigned long long)pointer_index >= info.counts[0]) {
        printf("MiniGDB: Structure array index out of bounds.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    if (info.element_size == 0 ||
        (unsigned long long)pointer_index >
        ULLONG_MAX / info.element_size) {

        printf("MiniGDB: Invalid structure array offset.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    unsigned long long offset =
        (unsigned long long)pointer_index * info.element_size;

    if (offset > ULLONG_MAX - v.address) {
        printf("MiniGDB: Structure array address overflow.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    struct_type = info.resolved_type;
    struct_address = v.address + offset;

}
/* Existing pointer handling remains unchanged. */
else if (is_pointer_access || dereference_base ||
         pointer_arithmetic_base) {

        if (!v.is_pointer || v.value == 0) {
            printf("MiniGDB: '%s' is not a valid structure pointer.\n",
                   base_name);
            close_context(fd, dbg, scopes);
            return 1;
        }

        Dwarf_Attribute attr;
        Dwarf_Die target;

        if (!dwarf_attr(&v.type, DW_AT_type, &attr) ||
            !dwarf_formref_die(&attr, &target)) {
            printf("MiniGDB: Pointer target type unavailable.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

        int sign, ptr, arr;
        size_t size;

        if (type_info(&target, &struct_type, &size,
                      &sign, &ptr, &arr) == -1) {
            printf("MiniGDB: Cannot resolve structure type.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

struct_address = v.value;


	if (pointer_arithmetic_base) {

    if (size == 0) {
        printf("MiniGDB: Invalid pointer offset.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    unsigned long long magnitude;

    if (pointer_index < 0) {
        magnitude = (unsigned long long)(-(pointer_index + 1)) + 1;
    } else {
        magnitude = (unsigned long long)pointer_index;
    }

    if (magnitude > ULLONG_MAX / size) {
        printf("MiniGDB: Pointer offset overflow.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    unsigned long long offset = magnitude * size;

    if (pointer_index < 0) {

        if (offset > struct_address) {
            printf("MiniGDB: Pointer address underflow.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

        struct_address -= offset;

    } else {

        if (offset > ULLONG_MAX - struct_address) {
            printf("MiniGDB: Pointer address overflow.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

        struct_address += offset;
    }
}
    } else {
        if (v.is_pointer || !v.is_address) {
            printf("MiniGDB: '%s' is not a structure variable.\n",
                   base_name);
            close_context(fd, dbg, scopes);
            return 1;
        }

        struct_type = v.type;
        struct_address = v.address;
    }

    int tag = dwarf_tag(&struct_type);

    if (tag != DW_TAG_structure_type &&
        tag != DW_TAG_union_type) {
        printf("MiniGDB: '%s' is not a structure or union.\n",
               base_name);
        close_context(fd, dbg, scopes);
        return 1;
    }

/* Traverse nested structure members. */
char *saveptr = NULL;
char *part = strtok_r(member_name, ".", &saveptr);

if (!part) {
    printf("MiniGDB: Invalid member expression.\n");
    close_context(fd, dbg, scopes);
    return 1;
}

while (part) {
    Dwarf_Die member_die;
    unsigned long long offset;

	char array_indices[256] = "";

char *bracket = strchr(part, '[');

if (bracket) {

    if (strlen(bracket) >= sizeof(array_indices)) {
        printf("MiniGDB: Array expression is too long.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    strcpy(array_indices, bracket);
    *bracket = '\0';

    const char *p = array_indices;

    while (*p) {
        if (*p != '[') {
            printf("MiniGDB: Invalid array expression.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

        char *end;
        long index = strtol(p + 1, &end, 10);

        if (end == p + 1 || *end != ']' || index < 0) {
            printf("MiniGDB: Invalid array index.\n");
            close_context(fd, dbg, scopes);
            return 1;
        }

        p = end + 1;
    }
}
    /* Find the current member in the current structure. */
    if (find_struct_member(&struct_type, part,
                           &member_die, &offset) == -1) {

        printf("MiniGDB: Member '%s' not found.\n", part);
        close_context(fd, dbg, scopes);
        return 1;
    }

    if (struct_address > ULLONG_MAX - offset) {
        printf("MiniGDB: Structure member address overflow.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    struct_address += offset;

    /* Resolve the member's DWARF type. */
    Dwarf_Attribute attr;
    Dwarf_Die member_type, resolved;

    if (!dwarf_attr(&member_die, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &member_type)) {
        printf("MiniGDB: Cannot resolve member type.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    size_t size;
    int sign, ptr, arr;

    if (type_info(&member_type, &resolved, &size,
                  &sign, &ptr, &arr) == -1) {
        printf("MiniGDB: Cannot resolve member type.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    /* Check whether another member follows this one. */
    char *next_part = strtok_r(NULL, ".", &saveptr);

    int member_tag = dwarf_tag(&resolved);

    if (next_part) {
        /*
         * Intermediate member must be a nested
         * structure or union.
         */
        if (member_tag != DW_TAG_structure_type &&
            member_tag != DW_TAG_union_type) {
            printf("MiniGDB: '%s' is not a nested structure.\n",
                   part);
            close_context(fd, dbg, scopes);
            return 1;
        }

        struct_type = resolved;
        part = next_part;
        continue;
    }

/* Final member: display its value. */
printf("$%s = ", expression);

/* Handle array members with one or more dimensions. */
if (array_indices[0] != '\0') {

    if (member_tag != DW_TAG_array_type) {
        printf("MiniGDB: '%s' is not an array.\n", part);
        close_context(fd, dbg, scopes);
        return 1;
    }

    if (print_array_expression(pid, &resolved,
                               struct_address,
                               array_indices) == -1) {

        printf("\nMiniGDB: Cannot resolve array expression.\n");

    } else {
        printf("\n");
    }

    close_context(fd, dbg, scopes);
    return 1;
}
if (member_tag == DW_TAG_structure_type ||
    member_tag == DW_TAG_union_type) {

    if (print_struct_value(pid, &resolved,
                           struct_address) == -1) {
        printf("MiniGDB: Cannot display nested structure.\n");
    }

} else if (!arr && size > 0 && size <= 8) {

    unsigned long long value = 0;

    if (read_tracee(pid, struct_address,
                    &value, size) == -1) {
        printf("MiniGDB: Cannot read structure member.\n");
        close_context(fd, dbg, scopes);
        return 1;
    }

    Var result;
    memset(&result, 0, sizeof(result));

    result.size = size;
    result.is_signed = sign;
    result.is_pointer = ptr;

    print_value(&result, value);

} else {
    printf("MiniGDB: Unsupported structure member type.\n");
}

printf(" (at 0x%llx)\n", struct_address);
break;
}


    close_context(fd, dbg, scopes);
    return 1;
}


static void list_vars(const char *program, pid_t pid, int args_only)
{
    int fd; Dwarf *dbg; Dwarf_Die cu, *scopes = NULL;
    int nscopes; Dwarf_Addr pc; unsigned long long bias;
    struct user_regs_struct regs;
    if (find_context(program, pid, &fd, &dbg, &cu, &scopes,
                     &nscopes, &pc, &bias, &regs) == -1) {
        printf("MiniGDB: Cannot locate DWARF scope at current RIP. Stop inside a -g -O0 function.\n");
        return;
    }
    int found = 0;
    printf("\n========== %s =========\n", args_only ? "FUNCTION ARGUMENTS" : "LOCAL VARIABLES");
    for (int s = 0; s < nscopes; ++s) {
        Dwarf_Die child;
        if (dwarf_child(&scopes[s], &child) != 0) continue;
        do {
            int tag = dwarf_tag(&child);
            if ((args_only && tag == DW_TAG_formal_parameter) ||
                (!args_only && tag == DW_TAG_variable)) {
                Var v;
		if (make_var(pid, &child, pc, bias, &regs, &v) == 0) {
			
printf("%-20s = ", v.name);

int type_tag = dwarf_tag(&v.type);

if ((type_tag == DW_TAG_structure_type ||
     type_tag == DW_TAG_union_type) && v.is_address) {

    if (print_struct_value(pid, &v.type, v.address) == -1)
        printf("<unable to display structure>");

}

else if (v.is_array) {

    ArrayInfo info;

    if (get_array_info(&v.type, &info) == -1 ||
        print_array_recursive(pid, &info, v.address, 0) == -1) {

        printf("<unable to display array>");
    }

}
else {

    print_value(&v, v.value);

}

printf("\n");

    			found++;
		}
            }
            Dwarf_Die sibling;
            if (dwarf_siblingof(&child, &sibling) != 0) break;
            child = sibling;
        } while (1);
    }
    if (!found) printf("(No accessible %s at this instruction.)\n", args_only ? "arguments" : "local variables");
    printf("==============================\n");
    close_context(fd, dbg, scopes);
}

void dwarf_show_variables(const char *program, pid_t pid, int show_arguments)
{
    list_vars(program, pid, show_arguments != 0);
}


static int parse_pointer_arithmetic(const char *expression,
                                    char *name,
                                    size_t name_size,
                                    long long *index)
{
    while (*expression == ' ')
        expression++;

    if (*expression != '*' || expression[1] != '(')
        return 0;

    expression += 2;

    while (*expression == ' ')
        expression++;

    const char *start = expression;

    while ((*expression >= 'a' && *expression <= 'z') ||
           (*expression >= 'A' && *expression <= 'Z') ||
           (*expression >= '0' && *expression <= '9') ||
           *expression == '_') {
        expression++;
    }

    size_t len = (size_t)(expression - start);

    if (len == 0 || len >= name_size)
        return -1;

    memcpy(name, start, len);
    name[len] = '\0';

    while (*expression == ' ')
        expression++;

    char operation = *expression;

    if (operation != '+' && operation != '-')
        return -1;

    expression++;

    while (*expression == ' ')
        expression++;

    char *end;
    long long parsed_index = strtoll(expression, &end, 10);

    if (end == expression || parsed_index < 0)
        return -1;

    expression = end;

    while (*expression == ' ')
        expression++;

    if (*expression++ != ')')
        return -1;

    while (*expression == ' ')
        expression++;

    if (*expression != '\0')
        return -1;

    *index = (operation == '-') ? -parsed_index : parsed_index;

    return 1;
}

static int parse_nested_pointer_arithmetic(
    const char *expression,
    char *name,
    size_t name_size,
    long long *outer_index,
    long long *inner_index)
{
    while (*expression == ' ')
        expression++;

    if (strncmp(expression, "*(*", 3) != 0)
        return 0;

    expression += 3;

    while (*expression == ' ')
        expression++;

    int explicit_outer = 0;

    /* Detect the form: *(*(ptr + 1) + 2) */
    if (*expression == '(') {
        explicit_outer = 1;
        expression++;
    }

    const char *start = expression;

    while ((*expression >= 'a' && *expression <= 'z') ||
           (*expression >= 'A' && *expression <= 'Z') ||
           (*expression >= '0' && *expression <= '9') ||
           *expression == '_') {
        expression++;
    }

    size_t len = (size_t)(expression - start);

    if (len == 0 || len >= name_size)
        return -1;

    memcpy(name, start, len);
    name[len] = '\0';

    while (*expression == ' ')
        expression++;

    long long first = 0;
    long long second;

    if (explicit_outer) {
        if (*expression++ != '+')
            return -1;

        while (*expression == ' ')
            expression++;

        char *end;
        first = strtoll(expression, &end, 10);

        if (end == expression)
            return -1;

        expression = end;

        while (*expression == ' ')
            expression++;

        if (strncmp(expression, ") +", 3) != 0)
            return -1;

        expression += 3;
    } else {
        if (*expression != '+')
            return -1;

        expression++;
    }

    while (*expression == ' ')
        expression++;

    char *end;
    second = strtoll(expression, &end, 10);

    if (end == expression)
        return -1;

    expression = end;

    while (*expression == ' ')
        expression++;

    if (strcmp(expression, ")") != 0)
        return -1;

    *outer_index = first;
    *inner_index = second;

    return 1;
}


void dwarf_print_expression(const char *program, pid_t pid, const char *expression)
{
    while (*expression == ' ') expression++;
	
    /* Handle nested pointer arithmetic expressions first. */
    char nested_name[256];
    long long outer_index, inner_index;

    int nested = parse_nested_pointer_arithmetic(
        expression,
        nested_name,
        sizeof(nested_name),
        &outer_index,
        &inner_index
    );

    if (nested == -1) {
        printf("MiniGDB: Invalid nested pointer expression.\n");
        return;
    }

    if (nested == 1) {
        if (outer_index < 0 || inner_index < 0) {
            printf("MiniGDB: Negative pointer index is not supported.\n");
            return;
        }

        int fd;
        Dwarf *dbg;
        Dwarf_Die cu, *scopes = NULL;
        int nscopes;
        Dwarf_Addr pc;
        unsigned long long bias;
        struct user_regs_struct regs;

        if (find_context(program, pid, &fd, &dbg, &cu,
                         &scopes, &nscopes, &pc, &bias, &regs) == -1) {
            printf("MiniGDB: Cannot locate DWARF scope.\n");
            return;
        }

        Var v;

        if (find_variable(pid, scopes, nscopes, pc, bias,
                          &regs, nested_name, 0, &v) == -1 ||
            !v.is_pointer) {
            printf("MiniGDB: Pointer '%s' not found or unavailable.\n",
                   nested_name);
            close_context(fd, dbg, scopes);
            return;
        }

        printf("$*(*(%s + %lld) + %lld) = ",
               nested_name, outer_index, inner_index);

        if (print_nested_pointer_arithmetic(
                pid, &v.type, v.value,
                outer_index, inner_index) == -1) {
            printf("\nMiniGDB: Cannot evaluate nested pointer expression.\n");
        } else {
            printf("\n");
        }

        close_context(fd, dbg, scopes);
        return;
    }
	
    /* Handle pointer arithmetic expressions. */
    char pointer_name[256];
    long long pointer_index;

    int parsed = parse_pointer_arithmetic(
        expression,
        pointer_name,
        sizeof(pointer_name),
        &pointer_index
    );

    if (parsed == -1) {
        printf("MiniGDB: Invalid pointer arithmetic expression.\n");
        return;
    }

    if (parsed == 1) {
        int fd;
        Dwarf *dbg;
        Dwarf_Die cu, *scopes = NULL;
        int nscopes;
        Dwarf_Addr pc;
        unsigned long long bias;
        struct user_regs_struct regs;

        if (find_context(program, pid, &fd, &dbg, &cu,
                         &scopes, &nscopes, &pc, &bias, &regs) == -1) {
            printf("MiniGDB: Cannot locate DWARF scope.\n");
            return;
        }

        Var v;

        if (find_variable(pid, scopes, nscopes, pc, bias,
                          &regs, pointer_name, 0, &v) == -1 ||
            !v.is_pointer) {
            printf("MiniGDB: Pointer '%s' not found or unavailable.\n",
                   pointer_name);
            close_context(fd, dbg, scopes);
            return;
        }

printf("$*(%s %lld) = ", pointer_name, pointer_index);
        if (print_pointer_arithmetic(pid, &v.type,
                                     v.value, pointer_index) == -1) {
            printf("\nMiniGDB: Cannot evaluate pointer expression.\n");
        } else {
            printf("\n");
        }

        close_context(fd, dbg, scopes);
        return;
    }

	    /* Handle structure-member expressions first. */
    if (print_member_expression(program, pid, expression)){
        return;
}
	char name[256];
char indices[256] = "";

int deref = 0;

if (*expression == '*') {
    deref = 1;
    expression++;
}

const char *bracket = strchr(expression, '[');

size_t n = bracket ?
           (size_t)(bracket - expression) :
           strlen(expression);

if (n == 0 || n >= sizeof(name)) {
    printf("Usage: print VARIABLE | *POINTER | ARRAY[INDEX]\n");
    return;
}

memcpy(name, expression, n);
name[n] = '\0';

if (bracket) {
    if (strlen(bracket) >= sizeof(indices)) {
        printf("MiniGDB: Array expression is too long.\n");
        return;
    }

    strcpy(indices, bracket);

    /* Validate every bracket and index. */
    const char *p = indices;

    while (*p) {
        if (*p != '[') {
            printf("MiniGDB: Invalid array expression.\n");
            return;
        }

        char *end;
        long index = strtol(p + 1, &end, 10);

        if (end == p + 1 || *end != ']' || index < 0) {
            printf("MiniGDB: Invalid array index.\n");
            return;
        	}

        	p = end + 1;
    	  }
	}

    int fd; Dwarf *dbg; Dwarf_Die cu, *scopes = NULL;
    int nscopes; Dwarf_Addr pc; unsigned long long bias;
    struct user_regs_struct regs;
    if (find_context(program, pid, &fd, &dbg, &cu, &scopes,
                     &nscopes, &pc, &bias, &regs) == -1) {
        printf("MiniGDB: Cannot locate DWARF scope at current RIP.\n"); return;
    }
    Var v;
    if (find_variable(pid, scopes, nscopes, pc, bias, &regs, name, 0, &v) == -1) {
        printf("MiniGDB: Variable '%s' not found or unavailable here.\n", name);
        close_context(fd, dbg, scopes); return;
    }
    unsigned long long value = v.value;
    unsigned long long addr = v.address;
	if (indices[0] != '\0') {

    Dwarf_Die array_type = v.type;

    unsigned long long base_address;

	if (v.is_pointer) {
    Dwarf_Attribute attr;
    Dwarf_Die target;

    if (v.value == 0 ||
        !dwarf_attr(&v.type, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &target)) {
        printf("MiniGDB: Invalid array pointer.\n");
        close_context(fd, dbg, scopes);
        return;
    }

    Dwarf_Die target_resolved;
    size_t target_size;
    int target_sign, target_ptr, target_array;

    if (type_info(&target, &target_resolved,
                  &target_size, &target_sign,
                  &target_ptr, &target_array) == -1) {
        printf("MiniGDB: Cannot resolve pointer target.\n");
        close_context(fd, dbg, scopes);
        return;
    }

    /* Handle pointer-to-array separately. */
    if (target_array) {

        printf("$%s%s = ", name, indices);

        if (print_pointer_array_expression(
                pid, &target_resolved,
                v.value, indices) == -1) {
            printf("\nMiniGDB: Cannot resolve pointer array expression.\n");
        } else {
            printf("\n");
        }

        close_context(fd, dbg, scopes);
        return;
    }
	/* Handle ordinary pointer indexing. */
if (!target_array) {

    /* This branch currently supports one index. */
    if (indices[0] != '[' ||
        strchr(indices + 1, '[') != NULL) {
        printf("MiniGDB: Invalid pointer index expression.\n");
        close_context(fd, dbg, scopes);
        return;
    }

    char *end;
    long index = strtol(indices + 1, &end, 10);

    if (end == indices + 1 || *end != ']' ||
        end[1] != '\0' || index < 0) {
        printf("MiniGDB: Invalid pointer index.\n");
        close_context(fd, dbg, scopes);
        return;
    }

    printf("$%s%s = ", name, indices);

    if (print_pointer_arithmetic(
            pid, &v.type, v.value, index) == -1) {

        printf("\nMiniGDB: Cannot evaluate pointer index.\n");

    } else {
        printf("\n");
    }

    close_context(fd, dbg, scopes);
    return;
}
    /* Preserve the existing pointer handling. */
    array_type = target;
    base_address = v.value;

    } else if (v.is_array) {
        base_address = v.address;

    } else {
        printf("MiniGDB: '%s' is not an array or pointer.\n", name);
        close_context(fd, dbg, scopes);
        return;
    }
	
        printf("$%s%s = ", name, indices);

        if (print_array_expression(pid, &array_type,
                                   base_address, indices) == -1) {
            printf("\nMiniGDB: Cannot resolve array expression.\n");
        } else {
            printf("\n");
        }

        close_context(fd, dbg, scopes);
        return;

    } else if (deref) {
        if (!v.is_pointer || value == 0) {
            printf("MiniGDB: '%s' is not a valid non-null pointer.\n", name);
            close_context(fd, dbg, scopes); return;
        }
        Dwarf_Attribute a; Dwarf_Die target, resolved;
        if (!dwarf_attr(&v.type, DW_AT_type, &a) || !dwarf_formref_die(&a, &target)) {
            printf("MiniGDB: Pointer target type is unavailable.\n"); close_context(fd, dbg, scopes); return;
        }
	
	int sign, ptr, arr;
	size_t target_size;

	if (type_info(&target, &resolved, &target_size,
              &sign, &ptr, &arr) == -1) {
    	printf("MiniGDB: Unsupported pointer target type.\n");
    	close_context(fd, dbg, scopes);
    		return;
	}

	/* Handle structure and union pointers separately. */
	int target_tag = dwarf_tag(&resolved);

	if (target_tag == DW_TAG_structure_type ||
    	target_tag == DW_TAG_union_type) {
    	if (print_struct_value(pid, &resolved, value) == -1)
        	printf("MiniGDB: Cannot display structure members.\n");
    	else
        	printf(" (at 0x%llx)\n", value);

    	close_context(fd, dbg, scopes);
    	return;
	}

	if (target_size > 8) {
    	printf("MiniGDB: Unsupported pointer target type.\n");
    	close_context(fd, dbg, scopes);
    	return;
	} 

        unsigned long long pointed = 0;
        if (read_tracee(pid, value, &pointed, target_size) == -1) {
            printf("MiniGDB: Cannot read memory at 0x%llx.\n", value); close_context(fd, dbg, scopes); return;
        }
        v.size = target_size; v.is_signed = sign; v.is_pointer = ptr;
        printf("$*%s = ", name); print_value(&v, pointed); printf(" (at 0x%llx)\n", value);
    } else {
        printf("$%s = ", name); print_value(&v, value);
        if (v.is_address) printf(" (at 0x%llx)", addr);
        printf("\n");
    }
    close_context(fd, dbg, scopes);
}

/* Write an integer without modifying neighbouring bytes. */
static int write_tracee_int(pid_t pid,
                            unsigned long long address,
                            int value)
{
    unsigned long long aligned;
    size_t offset;
    long word;

    aligned = address - (address % sizeof(long));
    offset = address - aligned;

    /* This version supports integers within one machine word. */
    if (offset + sizeof(int) > sizeof(long))
    {
        errno = EINVAL;
        return -1;
    }

    errno = 0;

    word = ptrace(PTRACE_PEEKDATA,
                  pid,
                  (void *)(uintptr_t)aligned,
                  NULL);

    if (word == -1 && errno != 0)
        return -1;

    /* Replace only the bytes belonging to the integer. */
    memcpy((unsigned char *)&word + offset,
           &value,
           sizeof(value));

    if (ptrace(PTRACE_POKEDATA,
               pid,
               (void *)(uintptr_t)aligned,
               (void *)(uintptr_t)(unsigned long)word) == -1)
    {
        return -1;
    }

    return 0;
}

void dwarf_set_variable(const char *program,
                        pid_t pid,
                        const char *expression)
{
    char name[256];
    int pos = 0;
    char *end;
    long value;

    /* Extract variable name and assignment operator. */
    if (sscanf(expression,
               " %255[a-zA-Z0-9_] = %n",
               name, &pos) != 1 ||
        pos == 0 ||
        (!isalpha((unsigned char)name[0]) &&
         name[0] != '_'))
    {
        printf("Usage: set var NAME = VALUE\n");
        return;
    }

    /* Extract the new integer value. */
    errno = 0;
    value = strtol(expression + pos, &end, 0);

    if (end == expression + pos ||
        errno != 0 ||
        value < INT_MIN ||
        value > INT_MAX)
    {
        printf("MiniGDB: Invalid integer value.\n");
        return;
    }

    while (isspace((unsigned char)*end))
        end++;

    if (*end != '\0')
    {
        printf("MiniGDB: Invalid assignment.\n");
        return;
    }

    int fd;
    Dwarf *dbg;
    Dwarf_Die cu, *scopes = NULL;
    int nscopes;
    Dwarf_Addr pc;
    unsigned long long bias;
    struct user_regs_struct regs;

    /* Obtain the current DWARF scope. */
    if (find_context(program, pid, &fd, &dbg, &cu,
                     &scopes, &nscopes, &pc,
                     &bias, &regs) == -1)
    {
        printf("MiniGDB: Cannot locate DWARF scope.\n");
        return;
    }

    Var v;

    /* Find the variable in the current scope. */
    if (find_variable(pid, scopes, nscopes,
                      pc, bias, &regs,
                      name, 0, &v) == -1)
    {
        printf("MiniGDB: Variable '%s' not found.\n", name);
        goto cleanup;
    }

    Dwarf_Attribute attr;
    Dwarf_Die declared_type;
    Dwarf_Word encoding;

    /* Restrict this implementation to plain signed integers. */
    if (!v.is_address ||
        v.is_pointer ||
        v.is_array ||
        v.size != sizeof(int) ||
        !dwarf_attr(&v.die, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &declared_type) ||
        dwarf_tag(&declared_type) != DW_TAG_base_type ||
        !dwarf_attr(&declared_type, DW_AT_encoding, &attr) ||
        dwarf_formudata(&attr, &encoding) != 0 ||
        encoding != DW_ATE_signed)
    {
        printf("MiniGDB: Only ordinary memory-resident int "
               "variables are supported.\n");

        goto cleanup;
    }

    /* Reject complex or unsupported DWARF locations. */
    Dwarf_Op *ops = NULL;
    size_t nops = 0;

    if (!dwarf_attr(&v.die, DW_AT_location, &attr) ||
        dwarf_getlocation(&attr, &ops, &nops) != 0 ||
        nops != 1 ||
        (ops[0].atom != DW_OP_fbreg &&
         ops[0].atom != DW_OP_addr))
    {
        printf("MiniGDB: Unsupported variable location.\n");
        goto cleanup;
    }

    /* Modify the target process memory. */
    if (write_tracee_int(pid, v.address, (int)value) == -1)
    {
        perror("MiniGDB: Memory write failed");
        goto cleanup;
    }

    printf("MiniGDB: %s updated successfully.\n", name);

    /* Display the updated value. */
    dwarf_print_expression(program, pid, name);

cleanup:
    close_context(fd, dbg, scopes);
}


