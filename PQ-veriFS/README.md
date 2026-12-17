# PQ-VeriFS: Post-Quantum File Integrity and Flash Storage Co-Design for Resource-Constrained Linux Edge Devices

`PQ-VeriFS` is a post-quantum Linux file integrity verification system co-designed for flash-backed, memory-constrained ARM64 edge devices (e.g., Raspberry Pi 5). It resolves three architectural mismatches introduced when replacing classical ECDSA/RSA signatures with NIST FIPS 204 (`ML-DSA`) and FIPS 205 (`SLH-DSA`) signatures in Linux IMA/EVM and `fs-verity`:

1. **Inline-Pinned 64-Byte Binding Tags (`src/xattr_tag.c`)**: Stores a compact **64-byte** packed binding tag (`pqvf_inline_tag_t`) under `security.bpf.pqvf` (8-byte suffix after `security.` compression = **96/96 B exact inline** inside a 256-byte `ext4` inode), satisfying kernel `bpf_get_file_xattr()` prefix rules while completely eliminating per-file external 4 KB `xattr` blocks, hidden `ea_inode` allocations, and `ENOSPC` failures on default `ext4`.
2. **Flash-Aligned Dual-Tier Sequential Signature Packs (`src/sig_pack.c`, `src/merkle.c`)**: Aggregates co-accessed static files into 4 KB page-aligned append-only Merkle packs with hardened **96-byte leaf entries** (raw POSIX fields, `FS_IOC_GETVERSION` `i_gen`, 128-bit `evm_meta_hash`, 128-bit `path_hash`, and 256-bit digest) signed with **one** amortized PQC/Hybrid signature, while routing mutable/dynamic edge files to crash-safe append-only log slots (`fdatasync` + atomic `rename`).
3. **Eviction-Resilient Working-Set Verification Cache & eBPF LSM (`src/vcache.c`, `bpf/pqverifs_lsm.bpf.c`)**: Decouples verified integrity state from Linux VFS inode cache (`integrity_iint_cache`) shrinker pressure using compact 32-byte slots (~3.2 MB for 100,000 files) with adaptive `eBWS` working-set frequency pinning (8-way in user space; 4-way `BPF_MAP_TYPE_ARRAY` in the Linux 7.0+/7.2+ eBPF LSM prototype) and immediate invalidation on write/metadata/rename/unlink/unmount hooks.

## Supported Signature Algorithms (OpenSSL 3.5+ Native FIPS 204/205)

- `ECDSA-P256` (71–72 B)
- `RSA-2048` (256 B)
- `ML-DSA-44` (2,420 B)
- `ML-DSA-65` (3,309 B)
- `ML-DSA-87` (4,627 B — CNSA 2.0 signature parameter set paired with HW SHA-256)
- `SLH-DSA-SHA2-128s` (7,856 B)
- `SLH-DSA-SHA2-128f` (17,088 B)
- `Hybrid-ECDSA+ML-DSA-65` (~3,381–3,383 B)

## Directory Layout

```text
PQ-veriFS/
├── include/pqverifs.h            # Packed 64B inline tag, 64B pack header, 96B leaf, 32B ERVC ABI
├── src/
│   ├── crypto.c                  # OpenSSL 3.5.7 EVP PQC/Hybrid sign/verify + HW SHA-256 / fs-verity root
│   ├── merkle.c                  # Domain-separated SHA-256 Merkle tree (0x00 leaf / 0x01 node)
│   ├── xattr_tag.c               # 64B inline xattr tag + FS_IOC_GETVERSION + 128-bit metadata/path hashing
│   ├── vcache.c                  # 8-way ERVC (eBWS vs Pure LRU) + 128-slot authenticated pack cache
│   ├── sig_pack.c                # Dual-tier flash-aligned sequential pack manager & verifier
│   └── pqverifs_cli.c            # Command-line utility
├── bpf/pqverifs_lsm.bpf.c        # Linux 7.0+/7.2+ eBPF LSM prototype (4-way BPF_MAP_TYPE_ARRAY eBWS)
├── tests/test_pqverifs.c         # 23 functional, tamper-detection & oversubscribed eBWS-vs-LRU tests
├── benchmarks/bench_rigorous.c   # 7-experiment Raspberry Pi 5 physical microSD (dio=1) benchmark suite
├── scripts/run_real_experiments.sh # Direct-I/O loopback setup on /dev/mmcblk0p2 @ locked 2.4 GHz
└── results/rigorous/             # Measured CSV outputs
```

## Build, Test & Benchmark

```bash
make all                                # Builds pqverifs, test_pqverifs, bench_suite, bench_rigorous
make test                               # Runs all 23 functional, security & cache tests
sudo ./scripts/run_real_experiments.sh  # Runs 7-experiment physical microSD (dio=1, 2.4 GHz) suite
```
