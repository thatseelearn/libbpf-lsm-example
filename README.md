# libbpf-lsm-example: eBPF + LSM으로 파일 삭제 제한하기

특정 프로세스(또는 실행 파일)가 지정된 디렉토리 내에서만 파일을 삭제할 수 있도록 제한하는
LSM(Linux Security Module) BPF 프로그램 예제입니다.

## 배경 지식

### eBPF란?

eBPF(extended Berkeley Packet Filter)는 리눅스 커널 내부에서 샌드박스된 프로그램을
실행할 수 있게 해주는 기술입니다. 커널을 수정하거나 커널 모듈을 로드하지 않고도
커널의 동작을 확장할 수 있습니다.

```
┌─────────────────────────────────────────────────┐
│  User Space                                     │
│  ┌──────────┐    ┌──────────────┐               │
│  │ loader   │───▶│ BPF syscall  │               │
│  │ (이 예제) │    │ load/attach  │               │
│  └──────────┘    └──────┬───────┘               │
├─────────────────────────┼───────────────────────┤
│  Kernel Space           ▼                       │
│  ┌──────────────────────────────┐               │
│  │  BPF Verifier               │               │
│  │  (안전성 검증)               │               │
│  └──────────┬───────────────────┘               │
│             ▼                                   │
│  ┌──────────────────────────────┐               │
│  │  JIT Compiler               │               │
│  │  (네이티브 코드로 변환)      │               │
│  └──────────┬───────────────────┘               │
│             ▼                                   │
│  ┌──────────────────────────────┐               │
│  │  LSM Hook (path_unlink)     │◀── 커널 이벤트 │
│  │  BPF 프로그램 실행           │               │
│  └──────────────────────────────┘               │
└─────────────────────────────────────────────────┘
```

### LSM (Linux Security Module)

LSM은 리눅스 커널의 보안 프레임워크입니다. 커널의 주요 동작 지점에 **hook**을 배치하여
보안 정책을 적용합니다.

- **SELinux**, **AppArmor**, **Landlock** 등이 LSM으로 구현되어 있습니다.
- 커널 5.7부터 **BPF LSM**이 추가되어, eBPF 프로그램으로 LSM hook을 구현할 수 있게 되었습니다.

### BPF LSM의 동작 원리

```
프로세스가 파일 삭제 시도 (unlink syscall)
        │
        ▼
┌───────────────────┐
│ VFS Layer         │
│ vfs_unlink()      │
│        │          │
│        ▼          │
│ security_path_    │
│ unlink()          │──▶ 모든 LSM 모듈에 순차적으로 질의
│        │          │
│        │          │    ┌─────────┐
│        │          │    │AppArmor │──▶ 허용? → 0 반환
│        │          │    └─────────┘
│        │          │    ┌─────────┐
│        │          │    │BPF LSM  │──▶ 이 예제의 프로그램!
│        │          │    │(우리)   │    대상 확인 → 경로 확인
│        │          │    └─────────┘    → 0(허용) 또는 -EPERM(거부)
│        │          │
│        ▼          │
│ 모든 LSM이 허용   │
│ → 실제 삭제 수행  │
└───────────────────┘
```

1. 프로세스가 `unlink()` 시스템 콜을 호출합니다.
2. 커널의 VFS 계층에서 `security_path_unlink()` LSM hook을 호출합니다.
3. 등록된 모든 LSM 모듈(AppArmor, BPF LSM 등)이 순차적으로 확인합니다.
4. **하나라도 거부(-EPERM)하면** 삭제가 차단됩니다.
5. 모든 LSM이 허용(0)해야 실제 삭제가 수행됩니다.

## 프로그램 아키텍처

이 예제는 **3개의 BPF 프로그램**과 **5개의 BPF Map**으로 구성됩니다.

### BPF 프로그램

```
┌─────────────────────────────────────────────────────────┐
│  restrict_unlink (lsm.s/path_unlink)                    │
│  ─ 메인 정책: 대상 프로세스인지 확인 → 디렉토리 체크    │
│  ─ sleepable: bpf_d_path() 사용을 위해 필요             │
│                                                         │
│  1. PID 모드: target_pids 맵에서 현재 tgid 조회         │
│  2. EXE 모드: 현재 프로세스의 exe inode를 target과 비교  │
│  3. 대상이면: bpf_d_path(dir)로 경로 → 접두사 비교      │
│     매칭 → 허용(0), 불일치 → 거부(-EPERM)               │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  track_fork (tp_btf/sched_process_fork)                 │
│  ─ 부모 PID가 대상이면 자식 PID도 자동으로 대상에 추가  │
│  ─ 이를 통해 셸에서 실행한 rm 등 자식 프로세스도 제한   │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  track_exit (tp_btf/sched_process_exit)                 │
│  ─ 프로세스 종료 시 target_pids에서 제거 (맵 누수 방지) │
└─────────────────────────────────────────────────────────┘
```

### BPF Map

| Map 이름 | 타입 | 용도 |
|----------|------|------|
| `target_pids` | HASH(u32→u8) | 감시 대상 PID 목록 (fork 시 자동 추가) |
| `target_exe` | ARRAY(struct exe_id) | 대상 실행 파일의 inode+device (런타임 비교) |
| `allowed_dir` | ARRAY(char[256]) | 삭제가 허용되는 디렉토리 경로 |
| `config_map` | ARRAY(struct config) | 동작 모드 (PID/EXE/BOTH) |
| `heap` | PERCPU_ARRAY(char[256]) | 경로 버퍼 (스택 오버플로 방지) |

### 두 가지 타겟팅 모드

#### PID 모드 (`-p`)

```
셸 (PID 1234) ──fork──▶ rm (PID 1235)
     │                       │
     │ target_pids에 등록     │ track_fork가 자동 등록
     │                       │
     ▼                       ▼
  unlink 시도 → 정책 적용   unlink 시도 → 정책 적용
```

- 지정한 PID와 그 **모든 자식 프로세스**가 제한됩니다.
- `sched_process_fork` 트레이스포인트에서 자동으로 자식 PID를 추가합니다.
- 프로세스 종료 시 `sched_process_exit`에서 자동 정리됩니다.

#### EXE 모드 (`-e`)

```
유저 공간: stat("/usr/bin/rm") → inode=34697, dev=0xFD00001
                    │
                    ▼
            target_exe 맵에 저장
                    │
BPF 프로그램:       ▼
  unlink 시도 시 → current->mm->exe_file->f_inode->i_ino 읽기
                 → target_exe와 비교
                 → 일치하면 디렉토리 체크
```

- 실행 파일의 **inode 번호 + 디바이스 번호**로 매칭합니다.
- **아직 실행되지 않은 프로세스**도 실행 시점에 자동으로 매칭됩니다.
- 심볼릭 링크를 통해 실행해도 최종 바이너리의 inode로 비교하므로 정확합니다.

### BPF 프로그램의 제약 사항과 해결

BPF 프로그램은 커널 안에서 실행되므로 안전성 보장을 위해 엄격한 제약이 있습니다.
이 예제에서 부딪힌 제약과 해결 방법을 정리합니다.

| 제약 | 문제 | 이 예제의 해결 방법 |
|------|------|---------------------|
| **스택 512바이트** | 경로 버퍼(`char[256]`)가 스택의 절반을 차지 | `PERCPU_ARRAY` 맵을 heap으로 사용 |
| **무한 루프 불가** | 문자열 비교에 반복문이 필요 | 정적 상한이 있는 bounded loop (`MAX_PATH_LEN`) |
| **`bpf_d_path`는 sleepable 필요** | 일반 LSM hook에서 호출 불가 | `lsm.s/` 섹션 사용 (sleepable BPF) |
| **`bpf_d_path`는 trusted ptr 필요** | `BPF_CORE_READ`로 읽은 포인터는 scalar → 거부됨 | exe는 inode 번호 비교로 대체, dir은 hook 인자 활용 |
| **dev_t 인코딩 차이** | 유저 공간 `stat()`과 커널 `s_dev`의 형식이 다름 | `(major << 20) \| minor`로 변환 |
| **verifier 명령어 한계** (100만) | 큰 반복문이 상태 폭발을 일으킴 | 비대상 프로세스는 조기 반환으로 hot path 최소화 |

### 알려진 제한 사항

- **경로 길이 255자 제한**: `bpf_d_path()`에 전달하는 버퍼와 `allowed_dir` 맵이
  256바이트(`MAX_PATH_LEN`)로 고정되어 있습니다. 허용 디렉토리나 삭제 대상 파일의
  부모 디렉토리 경로가 255자를 초과하면 `bpf_d_path()`가 실패하여 삭제가
  **의도치 않게 차단**됩니다. 리눅스의 `PATH_MAX`(4096)에 비하면 짧지만,
  일반적인 사용에서 255자를 넘는 디렉토리 경로는 드뭅니다. 이 값을 늘리면
  BPF verifier의 명령어 처리량이 증가하므로 트레이드오프가 있습니다.
- **동시 대상 PID 수 1024개**: `target_pids` 맵의 `max_entries`가 1024입니다.
  fork가 빈번한 워크로드에서는 부족할 수 있습니다.
- **같은 대상에 대해 여러 인스턴스 실행 시 충돌**: 같은 실행 파일(예: `/usr/bin/rm`)에
  대해 허용 디렉토리를 달리하여 `restrict_unlink`를 여러 개 실행하면, 각 인스턴스가
  독립적인 BPF 프로그램을 `path_unlink` hook에 attach합니다. LSM은 등록된 모든
  프로그램을 순차 호출하고, **하나라도 -EPERM을 반환하면 삭제가 차단**됩니다.
  따라서 인스턴스 A가 `/tmp/a/`를 허용하고 인스턴스 B가 `/tmp/b/`를 허용하면,
  `/tmp/a/` 내 삭제는 B가 거부하고 `/tmp/b/` 내 삭제는 A가 거부하여 결과적으로
  **어디서도 삭제가 불가능**해집니다. 여러 디렉토리를 허용하려면 하나의 인스턴스에서
  `allowed_dir` 맵을 다중 엔트리로 확장하는 설계 변경이 필요합니다.

## 시스템 요구 사항

- Ubuntu 24.04 이상 (커널 6.1+)
- `CONFIG_BPF_LSM=y` 커널 설정
- 패키지: `clang`, `llvm`, `libbpf-dev`, `bpftool`, `libelf-dev`, `zlib1g-dev`

### 패키지 설치

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev bpftool \
    linux-tools-common linux-headers-$(uname -r) \
    libelf-dev zlib1g-dev
```

### BPF LSM 활성화 (중요!)

커널에 `CONFIG_BPF_LSM=y`가 설정되어 있어도, 부트 파라미터에 `bpf`가 LSM 목록에
포함되어야 합니다.

현재 LSM 목록 확인:

```bash
cat /sys/kernel/security/lsm
```

출력에 `bpf`가 없다면 GRUB 설정을 수정합니다:

```bash
sudo vi /etc/default/grub

# GRUB_CMDLINE_LINUX에 추가:
GRUB_CMDLINE_LINUX="lsm=landlock,lockdown,yama,integrity,apparmor,bpf"

sudo update-grub
sudo reboot
```

재부팅 후 확인:

```bash
cat /sys/kernel/security/lsm
# 출력에 bpf가 포함되어야 함
```

## 빌드

```bash
make
```

빌드 과정:

```
bpftool btf dump  →  vmlinux.h       (커널 타입 정의)
clang -target bpf →  .bpf.o          (BPF 바이트코드)
bpftool gen skel  →  .skel.h         (로더 인터페이스)
clang             →  restrict_unlink  (실행 파일)
```

## 사용법

```bash
# PID 모드: PID와 모든 자식 프로세스에 정책 적용
sudo ./restrict_unlink -p <PID> -d <directory>

# EXE 모드: 해당 실행 파일의 모든 인스턴스에 정책 적용
sudo ./restrict_unlink -e <executable> -d <directory>

# 혼합 모드: PID와 EXE 모두 적용
sudo ./restrict_unlink -p <PID> -e <executable> -d <directory>
```

### 테스트 방법

#### PID 모드 테스트 (자식 프로세스 추적 포함)

터미널 1 — 대상 셸 시작:

```bash
bash        # 새 셸 시작
echo $$     # PID 확인 (예: 1234)
```

터미널 2 — 정책 적용:

```bash
sudo ./restrict_unlink -p 1234 -d /tmp/sandbox
```

터미널 1 — 테스트:

```bash
mkdir -p /tmp/sandbox
touch /tmp/sandbox/allowed.txt
touch /tmp/important.txt

# 허용: sandbox 내 파일 삭제 (rm은 자식 프로세스이지만 자동 추적됨)
rm /tmp/sandbox/allowed.txt    # 성공

# 거부: sandbox 외부 파일 삭제
rm /tmp/important.txt           # Operation not permitted
```

#### EXE 모드 테스트

터미널 1 — 정책 적용:

```bash
sudo ./restrict_unlink -e /usr/bin/rm -d /tmp/sandbox
```

터미널 2 — 테스트:

```bash
mkdir -p /tmp/sandbox
touch /tmp/sandbox/allowed.txt
touch /tmp/important.txt

# 허용: sandbox 내 파일 삭제
rm /tmp/sandbox/allowed.txt    # 성공

# 거부: sandbox 외부 파일 삭제
rm /tmp/important.txt           # Operation not permitted

# 다른 프로그램으로는 삭제 가능 (rm만 제한됨)
python3 -c "import os; os.unlink('/tmp/important.txt')"  # 성공
```

#### 로그 확인

```bash
sudo cat /sys/kernel/debug/tracing/trace_pipe
# restrict_unlink: ALLOW dir=/tmp/sandbox/
# restrict_unlink: DENY dir=/tmp/
# track_fork: parent=1234 -> child=1235
```

## 파일 구조

```
.
├── Makefile                 # 빌드 설정
├── README.md                # 이 문서
├── restrict_unlink.bpf.c   # BPF 프로그램 (커널에서 실행, 3개 프로그램)
├── restrict_unlink.c        # 유저 공간 로더
└── .gitignore
```

## 핵심 개념 요약

| 개념 | 설명 |
|------|------|
| **eBPF** | 커널 내부에서 안전하게 실행되는 프로그램 기술 |
| **LSM** | 커널 보안 hook 프레임워크 (SELinux, AppArmor 등) |
| **BPF LSM** | eBPF로 LSM hook을 구현하는 방법 (커널 5.7+) |
| **libbpf** | eBPF 프로그램의 로드/관리를 위한 C 라이브러리 |
| **CO-RE** | Compile Once, Run Everywhere — BTF 기반 이식성 |
| **BPF Map** | 커널 ↔ 유저 공간 데이터 공유 구조 |
| **PERCPU_ARRAY** | CPU별 독립 메모리로, 스택 대신 heap으로 활용 |
| **Skeleton** | bpftool이 생성하는 타입 안전한 로더 인터페이스 |
| **Verifier** | BPF 프로그램의 안전성을 검증하는 커널 컴포넌트 |
| **Sleepable BPF** | `lsm.s/` — sleep 가능한 BPF 프로그램 (bpf_d_path 등 사용) |
| **tp_btf** | BTF 기반 raw tracepoint (타입 안전한 트레이스포인트) |
| **path_unlink** | 파일 삭제 시 호출되는 LSM hook (`struct path` 제공) |

## 참고 자료

- [eBPF.io](https://ebpf.io/) — eBPF 공식 사이트
- [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap) — libbpf 예제 프로젝트
- [BPF LSM 커널 문서](https://docs.kernel.org/bpf/prog_lsm.html)
- [LSM Hook 목록](https://github.com/torvalds/linux/blob/master/include/linux/lsm_hook_defs.h)

## 라이선스

GPL-2.0
