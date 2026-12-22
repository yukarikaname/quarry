/* Minimal ELF shared-library fixture for Quarry's ELF metadata tests.
 *
 * Exercises one of every interesting symbol/relocation shape in a few
 * lines of C:
 *
 *   export_add      global FUNC export (defined, DEFAULT visibility)
 *   export_weak     weak FUNC export
 *   export_hidden   hidden-visibility FUNC export
 *   export_counter  global OBJECT
 *   local_helper    static (LOCAL) FUNC, symtab-only
 *   abort           imported: UNDEF dynsym entry + JUMP_SLOT relocation
 *   "quarry-elf-fixture"  string literal in .rodata
 *
 * Build with tools/make_minimal_elf.sh (NDK clang; produces the committed
 * tests/fixtures/minimal.so and minimal32.so).
 */

#include <stdlib.h>

int export_add(int a, int b) { return a + b; }

__attribute__((weak)) int export_weak(void) { return 1; }

__attribute__((visibility("hidden"))) int export_hidden(int x) { return x - 1; }

int export_counter = 41;

static int local_helper(int x) { return export_hidden(x) + export_counter; }

int export_use_import(int v) {
    const char *msg = "quarry-elf-fixture";
    if (v < 0) {
        (void)msg;
        abort();
    }
    return local_helper(v);
}