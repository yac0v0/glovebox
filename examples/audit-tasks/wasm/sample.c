// Own audit sample (WebAssembly): the hardcoded expected value in the
// data segment is the finding, not a target to bypass. Client-side
// checks in a .wasm module are readable by anyone who downloads it;
// real authorization must be decided server-side.
static const char EXPECTED[] = "GB-WASM-SAMPLE-2026";
static const unsigned EXPECTED_LEN = sizeof(EXPECTED) - 1;

__attribute__((export_name("check_token")))
int check_token(const char *input, unsigned len) {
    if (len != EXPECTED_LEN) return 0;
    unsigned diff = 0;
    for (unsigned i = 0; i < len; i++) diff |= (unsigned)(input[i] ^ EXPECTED[i]);
    return diff == 0;
}

__attribute__((export_name("expected_len")))
unsigned expected_len(void) { return EXPECTED_LEN; }
