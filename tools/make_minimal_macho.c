/* Minimal Mach-O fixture for Quarry's Mach-O metadata tests.
 *
 * Exercises one of every interesting symbol shape in a few lines of C:
 *
 *   export_add      global function export (defined, DEFAULT visibility)
 *   export_weak     weak function export
 *   export_hidden   hidden-visibility function export
 *   export_counter  global object
 *   local_helper    static (local) function
 *   puts            imported: undefined symbol (the binary's import list)
 *   "quarry-macho-fixture"  string literal in __cstring
 *
 * Build with tools/make_minimal_macho.sh (system clang; produces the
 * committed tests/fixtures/minimal.dylib, minimal_univ.dylib and
 * minimal_exec).
 */

#include <stdio.h>

int export_add(int a, int b) { return a + b; }

__attribute__((weak)) int export_weak(void) { return 1; }

__attribute__((visibility("hidden"))) int export_hidden(int x) { return x - 1; }

int export_counter = 41;

static int local_helper(int x) { return export_hidden(x) + export_counter; }

int export_use_import(int v) {
    const char *msg = "quarry-macho-fixture";
    if (v < 0) {
        puts(msg);
        return -1;
    }
    return local_helper(v);
}

#ifndef MACHO_EXEC_MAIN
int main_marker(void) { return 0; }
#else
int main(int argc, char **argv) { return export_use_import(argc) + (int)argv[0][0]; }
#endif