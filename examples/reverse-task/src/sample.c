// Own audit sample: hardcoded check is the finding, not a target to bypass.
#include <stdio.h>
#include <string.h>
static const char *EXPECTED = "GB-SAMPLE-2026";
int check_license(const char *input) { return strcmp(input, EXPECTED) == 0; }
int main(int argc, char **argv) {
    if (argc > 1 && check_license(argv[1])) { puts("ok"); return 0; }
    puts("denied"); return 1;
}
