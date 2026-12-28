// Own-sample audit probe: instantiate the module for real (manual:
// "真机 instantiate 替代公式复现") and dump exported surface +
// behaviour on a wrong input. Does not extract or use the expected
// value; the audit finding is that it sits plaintext in the binary.
import { readFileSync } from "node:fs";
const bytes = readFileSync(new URL("./sample.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(bytes, {});
console.log("exports:", Object.keys(instance.exports).join(","));
console.log("expected_len():", instance.exports.expected_len());
const mem = new Uint8Array(instance.exports.memory.buffer);
const wrong = new TextEncoder().encode("GB-WASM-SAMPLE-0000");
mem.set(wrong, 1024);
console.log("check_token(wrong):", instance.exports.check_token(1024, wrong.length));
console.log("check_token(empty):", instance.exports.check_token(1024, 0));
