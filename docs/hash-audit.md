# Hash routing audit

Pins are in [`../provenance.json`](../provenance.json). The same pinned Alloy
instance is used by the guest, statement logic and vendored verifier. The runner
saves a target-specific Cargo dependency/feature tree for each isolated build and
rejects duplicate Alloy instances, missing native hooks, competing `sha3-keccak`
or `tiny-keccak` feature flags, or an accumulator feature in the wrong mode.
Alloy's `native-keccak` only affects one-shot hashing; its `Keccak256` streaming
struct explicitly ignores that hook and uses software SHA3/Keccak. Its presence
as a dependency alone therefore does not prove that the verifier is accelerated.

## Source paths

| Operation | Upstream path | Preimage bytes | Verification calls | Full-native routing |
| --- | --- | ---: | ---: | --- |
| FORS leaves/parents | `hash_node`, `hash_parent` | 64 / 80 | 24 × 11 = 264 | uncached one-shot |
| WOTS chain steps | `hash_node` | 64 | 3 × (192 − 128) = 192 | uncached one-shot |
| WOTS+C code | `encode` | 68 | 3 | uncached one-shot |
| Hypertree path parents | `hash_parent` | 80 | 8 + 8 + 10 = 26 | uncached one-shot |
| Message digest | `message_digest` | 84 | 2 | uncached one-shot |
| FORS root compression | `accumulator` | 48 + 24 × 16 = 432 | 1 | bounded → uncached one-shot |
| WOTS end compression | `accumulator` | 48 + 64 × 16 = 1072 | 3 | bounded → uncached one-shot |

These are **analytic counts for successful verification**, derived from the pinned
parameters and code. Early rejection on invalid input changes them. Every valid
WOTS+C codeword sums to 128, so its 64 chains take exactly 64 remaining steps.
Keccak's rate is 136 bytes; a preimage of length L needs floor(L / 136) + 1
permutations, including padding. Thus 432 bytes need 4, and 1072 bytes need 8.

| Mode | All verifier hashes | Native verifier invocations | Native verifier permutations | Software verifier permutations |
| --- | ---: | ---: | ---: | ---: |
| software | 491 | 0 | 0 | 515 |
| native-hook | 491 | 487 | 487 | 28 |
| full-native | 491 | 491 | 515 | 0 |

The public statement adds `batch + 1` hashes outside verification: one domain/
count seed and one ordered key/message/result chaining hash per entry. For valid
32-byte keys/messages each chaining preimage is 109 bytes, so each statement hash
uses one permutation. These extra hashes use software in `software`, and native
one-shot in both accelerated modes. CLI instruction totals include input/output,
validation, allocations and statement work. They do not isolate verifier-only cost.

## Streaming and signing audit

Only `HashContext::accumulator` constructs a streaming Keccak hasher in upstream
production code. Its consumers are FORS recovery, both target versions of FORS
`recover_trees`, WOTS recovery and both target versions of `recover_chains`.
The same constructor also serves FORS signing and WOTS `public_leaf` (keygen and
signing). All now share the gated alias. The 1072-byte bound covers all consumers;
FORS uses 432 bytes. Updates append exact byte slices in the original order.
Checked addition and a capacity assertion reject overflow; there is no truncation,
heap buffer, hash caching or local unsafe code. The new buffer alone has explicit
four-byte alignment; the original hash context and one-shot preimages are unchanged.

Other signing hashes (`derive_secret`, `expand_key`, `randomizer`) already use
`keccak256_uncached`. The x86 SIMD Keccak code is unchanged and cannot compile
into the RV32 guest. Tests compare all lengths from 0 to 1072 with streaming
Keccak, varied chunk sizes, all two-part splits at selected boundaries, and
capacity overflow; the full verification corpus passes with and without buffering.

## Build and runtime evidence

`scripts/audit_elf.py` scans executable ELF32 RISC-V sections for custom opcode
`0x0b`, funct3=4, funct7=0, used by OpenVM's `native_keccak256` hook. The runner
requires no sites in `software` and at least one site in both native modes.
For these pinned unstripped builds it also requires a software `keccak_p`
permutation symbol in `software` and `native-hook`, and its absence in
`full-native`. This differential confirms that the residual streaming software
permutation survives only in the partial-hook build. Logs retain static sites,
symbol names, and the ELF SHA-256. A site count is **not a
runtime invocation count**. The successful guest runs and native-mode rejection
checks compare public outputs against the software host oracle. The CLI does not
expose dynamic per-opcode counts, so the corresponding measurement is `null`.

The hook may allocate/copy unaligned input or output buffers. The aligned adapter
reduces that issue for its new input buffer; output alignment remains the hook's
responsibility. These measurements include the actual hook and any such overhead.
