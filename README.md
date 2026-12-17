# 🛡️ PQ-VeriFS: 리소스 제약 리눅스 엣지 장치를 위한 양자내성(PQC) 파일 무결성 및 플래시 스토리지 공동 설계

[![Platform](https://img.shields.io/badge/Hardware-Raspberry%20Pi%205%20(ARM64)-C51A4A?logo=raspberrypi&logoColor=white)](PQ-veriFS/)
[![Kernel](https://img.shields.io/badge/Linux-6.18%20%2F%207.0%2B%20eBPF%20LSM-FCC624?logo=linux&logoColor=black)](PQ-veriFS/bpf/pqverifs_lsm.bpf.c)
[![Crypto](https://img.shields.io/badge/OpenSSL%203.5.7-FIPS%20204%20ML--DSA%20%7C%20FIPS%20205%20SLH--DSA-721412)](PQ-veriFS/src/crypto.c)
[![Tests](https://img.shields.io/badge/Unit%20%26%20Security%20Tests-24%2F24%20Passing-2EA043)](PQ-veriFS/tests/test_pqverifs.c)
[![Paper](https://img.shields.io/badge/Manuscript-MDPI%20Electronics%20(24p%20PDF)-00599C?logo=latex&logoColor=white)](Paper-veriFS/template.pdf)

> **한 줄 요약:** 라즈베리 파이 5 같은 저전력 ARM64 플래시 엣지 리눅스 장치에 NIST 양자내성 전자서명(**ML-DSA**, **SLH-DSA**)을 파일 무결성(IMA/EVM)에 적용할 때 발생하는 **3대 붕괴(`ext4 ENOSPC` · 플래시 쓰기 증폭 · 메모리 압박 캐시 축출 폭풍)**를 커널 파일시스템 포맷 변경 없이 해결하는 **스토리지·캐시·하드웨어 공동 설계(Co-Design)** 시스템과 MDPI *Electronics* 논문 저장소입니다.

---

## 🧭 한눈에 보는 문제와 해결 구조 (Interactive Architecture)

```mermaid
flowchart LR
    subgraph App["1. User Space & Edge Apps"]
        A1["Edge Services / Containers<br/>open() · execve() · mmap()"]
        A2["Dual-Tier Pack Manager<br/>Co-access Grouping · FIPS 204/205"]
    end

    subgraph Kernel["2. Verification & eBPF LSM Plane (Linux 7.0+/7.2+ Target)"]
        K1["Policy Hook<br/>lsm.s/file_open · FMODE_WRITE"]
        K2["ERVC + Pack Cache<br/>32 B/slot · eBWS Freq Pinning<br/>(BPF_MAP_TYPE_ARRAY 4-way)"]
        K3["Crypto Engine (Cortex-A76)<br/>HW SHA-256 (1.46 GB/s)<br/>Amortized 1x PQC Verify / B files"]
    end

    subgraph Flash["3. Flash Storage Layer (Unmodified ext4 on microSD / NVMe)"]
        F1["256 B File Inode<br/>security.bpf.pqvf = 64 B<br/>(96/96 B Inline Exact, 0 Ext. Blocks)"]
        F2["Tier-1 Static Packs (*.pqpk)<br/>4 KB Aligned · 96 B Hardened Leaf<br/>1 Amortized ML-DSA / SLH-DSA Sig"]
        F3["Tier-2 Dynamic Log (*.pqdl)<br/>Crash-safe .tmp -> fdatasync -> rename<br/>/etc · OTA Hotpatches · IoT Logs"]
    end

    A1 --> K1
    K1 -- "Fast Hit (~1.1 us)" --> K2
    K2 -- "Cold Miss" --> K3
    K1 -- "Read 64 B Inline Tag" --> F1
    F1 -- "pack_id + entry_idx" --> F2
    A2 -- "Sequential 4 KB Writes" --> F2
    A2 -- "Incremental OTA" --> F3
```

---

## 🔍 왜 PQ-VeriFS가 필요한가? (라즈베리 파이 5 실측 3대 병목)

기존 ECDSA(72 B)·RSA-2048(256 B) 전제로 설계된 Linux IMA/EVM에 **34~240배 큰 NIST PQC 서명**(`ML-DSA-44`: 2,420 B, `ML-DSA-65`: 3,309 B, `ML-DSA-87`: 4,627 B, `SLH-DSA-128s`: 7,856 B, `128f`: 17,088 B)을 그대로 적용하면 실제 ARM64 microSD 장치에서 세 곳이 무너집니다.

1. **ARM64 하드웨어 암호 비대칭 (`4.37–5.02×` 격차):** Raspberry Pi 5(Cortex-A76)는 `SHA-256` 하드웨어 가속(`1,461 MB/s`)은 있지만 `SHA-3`/`SHAKE` 가속은 없어(`291 MB/s`), `ML-DSA-87` 1회 검증(`510.2 µs`)이 16 KB 파일 해싱(`14 µs`)보다 **36배 이상 느립니다.**
2. **`ext4 xattr` 붕괴 및 플래시 쓰기 증폭(WAF):** 기본 `ext4-256B`(및 `ext4-512B`)에서 `ML-DSA-87`·`SLH-DSA`·IMA+EVM 쌍은 **100% `ENOSPC` 실패**를 일으키며, `ea_inode`를 켜면 파일마다 숨김 inode + 2×4 KB 데이터 블록(+8 KB/file; 공존 보안 xattr 시 +12 KB/file)을 할당해 1,024파일 기준 **17.5 MB(공존 시 25.8 MB)의 저널 포함 물리 플래시 쓰기**를 유발합니다.
3. **메모리 압박 캐시 축출 폭풍:** IMA의 `integrity_iint_cache`는 VFS `inode` 수명에 종속되어, 엣지 RAM 압박 시 VFS shrinker가 inode를 내보낼 때마다 검증 기록이 날아가 **최대 2,909회의 중복 PQC 재검증**이 터집니다.

---

## 📊 핵심 실측 성과 요약 (Raspberry Pi 5 · 물리 microSD `dio=1` · 2.4 GHz 고정)

> 모든 I/O 실험은 Debian 13 `/tmp(tmpfs)`를 배제하고 **물리 Samsung 256 GB microSD (`/dev/mmcblk0p2`, raw `95.1 MB/s` [90.7 MiB/s])** 위에서 `losetup --direct-io=on`으로 직접 측정했습니다.

| 평가 항목 | 기존 `PQC-IMA` (`ea_inode`) | **`PQ-VeriFS` (제안)** | 개선 효과 |
| :--- | :---: | :---: | :---: |
| **`ext4-256B` `ML-DSA-87` / `SLH-DSA`** | **100% `ENOSPC` 실패** | **0% 실패 (`security.bpf.pqvf` 96/96 B 인라인)** | 외부 블록 **0개** |
| **디스크 메타데이터 (1,024파일, 96 B 리프)** | 4,096–8,192 KB (+1,024 숨김 inode; 공존 시 12,288 KB) | **192–256 KB** (숨김 inode 0개) | **21.3–42.7× 절감** (공존 시 **64.0×**) |
| **실제 커널 블록 계층 쓰기 (`/sys/block`)** | 8,752–17,516 KB | **1,332–1,396 KB** | **6.6–13.1× 절감** |
| **검증 지연 — Warm Page-Cache (`ML-DSA-87`)** | 536.7 µs/file | **30.2 µs** (Cold Pack) / **1.10 µs** (ERVC) | **17.8×** / **488×** |
| **검증 지연 — 실제 물리 microSD Cold I/O** | 847.6–2,052.2 µs/file | **359.1–617.0 µs/file** | **2.4–3.3× 단축** |
| **VFS 메모리 압박 (0→97%, 4,096 오픈)** | 134.7 → 1,544.6 ms (2,909회 검증) | **12.1 ms 고정** (4회 검증, 64 KB ERVC) | **11.1–127.3×** (`drop_caches=2` **145.2×**) |
| **과구독 ERVC 정책 (4,096파일, 4–32 KB)** | Pure LRU 적중률 46.8–67.9% | **`eBWS` 빈도 피닝 56.5–74.4%** | 미스 **18.1–23.9% 절감** |
| **증분 OTA 업데이트 (`k=4..256`, `dio=1`)** | 170.4–6,175.2 KB (`36.9–1,055.6 ms`) | **100.0–368.0 KB (`32.2–84.0 ms`)** | WAF **1.7–16.8×↓**, 커밋 **1.1–12.6×↑** |
| **실제 RPi OS 256파일 Cold-Start (30회 Paired)** | 610.7 ms (중앙값 591.2 ms, Δ **+272.0 ms**) | **329.1 ms** (중앙값 **316.9 ms**, Δ **+12.9 ms**) | **1.86×** (중앙값 **1.87×**, Vanilla 분산 내) |
| **공정 대칭 지속 처리량 (0% / 75% 캐시)** | 1,449 / 6,599 files/s | **11,961 / 46,536 files/s** | **8.25× / 7.05×** (쓰로틀링 없음) |

---

## 📂 저장소 구성 (클릭하여 탐색)

<details open>
<summary><b>1. <code>PQ-veriFS/</code> — C11 & eBPF LSM 구현체, 테스트 및 물리 microSD 벤치마크 (2,078 LoC)</b></summary>

- [`include/pqverifs.h`](PQ-veriFS/include/pqverifs.h) — 컴파일 타임 검증(`_Static_assert`)된 64 B 인라인 태그, 64 B 팩 헤더, 96 B 강화 Merkle 리프(원시 POSIX + `i_gen` + 풀 256비트 `path_hash`/`digest`), 32 B ERVC 슬롯 ABI
- [`src/crypto.c`](PQ-veriFS/src/crypto.c) — OpenSSL 3.5.7 EVP 네이티브 `ML-DSA-44/65/87`, `SLH-DSA-128s/128f`, `ECDSA-P256`, `RSA-2048`, `Hybrid`, HW `SHA-256` 및 4 KB `fs-verity` 루트
- [`src/xattr_tag.c`](PQ-veriFS/src/xattr_tag.c) — `security.bpf.pqvf` 64 B 인라인 태그, `FS_IOC_GETVERSION`(`i_gen`), 128비트 메타데이터·경로 해싱
- [`src/merkle.c`](PQ-veriFS/src/merkle.c) — RFC 6962 도메인 분리(`0x00` 리프 / `0x01` 내부 노드) SHA-256 Merkle 트리
- [`src/vcache.c`](PQ-veriFS/src/vcache.c) — 8-way 셋 연관 ERVC(`eBWS` 빈도 피닝 vs `Pure LRU` 선택 가능) + 128슬롯 인증 팩 캐시
- [`src/sig_pack.c`](PQ-veriFS/src/sig_pack.c) & [`src/pqverifs_cli.c`](PQ-veriFS/src/pqverifs_cli.c) — 이중 계층 4 KB 순차 팩 생성·검증기 및 CLI
- [`bpf/pqverifs_lsm.bpf.c`](PQ-veriFS/bpf/pqverifs_lsm.bpf.c) — Linux 7.0+/7.2+ 타깃 eBPF LSM 프로토타입(`BPF_MAP_TYPE_ARRAY` 4-way eBWS 캐시 + `lsm.s/file_open` + 즉시 무효화 훅)
- [`tests/test_pqverifs.c`](PQ-veriFS/tests/test_pqverifs.c) — 24개 기능·보안 변조 탐지(256비트 `path_hash` 스왑 포함)·과구독 캐시 단위 테스트
- [`benchmarks/bench_rigorous.c`](PQ-veriFS/benchmarks/bench_rigorous.c) & [`scripts/run_real_experiments.sh`](PQ-veriFS/scripts/run_real_experiments.sh) — 7종 물리 microSD `dio=1` 벤치마크 및 자동 실행 스크립트
- [`results/rigorous/`](PQ-veriFS/results/rigorous/) — 라즈베리 파이 5 실측 원시 CSV 13종

</details>

<details open>
<summary><b>2. <code>Paper-veriFS/</code> — MDPI <i>Electronics</i> 논문 LaTeX 소스, 벡터 TikZ 그림 및 최종 PDF</b></summary>

- **[`Paper-veriFS/template.pdf`](Paper-veriFS/template.pdf)** — 최종 컴파일된 **24페이지 MDPI *Electronics* 투고용 PDF**
- [`template.tex`](Paper-veriFS/template.tex) · [`Intro.tex`](Paper-veriFS/Intro.tex) · [`Background.tex`](Paper-veriFS/Background.tex) · [`Design.tex`](Paper-veriFS/Design.tex) · [`Evaluation.tex`](Paper-veriFS/Evaluation.tex) · [`relatedwork.tex`](Paper-veriFS/relatedwork.tex) · [`Limitation and Future works.tex`](Paper-veriFS/Limitation%20and%20Future%20works.tex) · [`conclusion.tex`](Paper-veriFS/conclusion.tex)
- [`paper.bib`](Paper-veriFS/paper.bib) — 41편 교차 검증 완료 참고문헌 (자기인용률 **7.3%**, Linux 7.2 IMA ML-DSA · IPE LSM · ICDCS '26 CITADEL 정식 서지 반영)
- [`tikz_src/`](Paper-veriFS/tikz_src/) & [`figure/`](Paper-veriFS/figure/) — 14종 독립 TikZ/`pgfplots` 벡터 도식·그래프 소스 및 컴파일 PDF
- [`data/`](Paper-veriFS/data/) — 논문 내 모든 그래프와 표를 직접 생성하는 13개 실측 CSV

</details>

---

## 🚀 빌드 · 테스트 · 재현 가이드

<details>
<summary><b>Step 1. 프로토타입 빌드 및 23개 보안/기능 단위 테스트 실행</b></summary>

```bash
cd PQ-veriFS
make all
make test
# 기대 출력: Summary: 24 passed, 0 failed.
```

</details>

<details>
<summary><b>Step 2. 라즈베리 파이 5 물리 microSD Direct-I/O 전체 벤치마크 재현 (root 권한 필요)</b></summary>

```bash
cd PQ-veriFS
sudo ./scripts/run_real_experiments.sh
# - CPU 4코어 performance(2.4 GHz) 자동 고정 및 종료 시 원복
# - /dev/mmcblk0p2 영구 경로에 ext4-256B / ext4-512B / ext4-ea_inode 생성 후 losetup --direct-io=on 마운트
# - 결과 CSV는 PQ-veriFS/results/rigorous/*.csv 에 저장됨
```

</details>

<details>
<summary><b>Step 3. 논문 PDF 및 TikZ 벡터 그림 재컴파일 (TeX Live 2024+)</b></summary>

```bash
cd Paper-veriFS
pdflatex template.tex && bibtex template && pdflatex template.tex && pdflatex template.tex
# 출력: Paper-veriFS/template.pdf (24 pages, 0 errors, 0 BibTeX warnings)
```

</details>

---

## 🏛️ 연구실 정보 (Affiliation)
- **Bigdata & HPC Lab**, Department of Computer Science, Seoul National University of Science and Technology (SeoulTech)
- Contact: `sunggonkim@seoultech.ac.kr`
