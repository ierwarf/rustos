/* Guest check of the NT surface a Wine-hosted PE reaches through ntdll:
 * user APCs and alertable waits, access tokens, file information classes,
 * FSCTLs, timer resolution, error mode, process information and the
 * platform profile (locale, code pages, time zone, system DPI). Prints one
 * "ntprobe:" evidence line per failed check and a final PASS/FAILED line. The
 * same executable runs on Windows. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#include <stdint.h>

static void trace(const char *text, size_t size)
{
#ifdef RUSTOS_UI_TEST
    uint64_t nr = 0x52550001;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(text), "S"(size) : "rcx", "r11", "memory");
#else
    (void)size;
    OutputDebugStringA(text);
#endif
}

static unsigned checks, failures;

static void put_hex(char *out, unsigned *at, unsigned long long value)
{
    static const char digits[] = "0123456789abcdef";
    out[(*at)++] = '0';
    out[(*at)++] = 'x';
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        unsigned digit = (value >> shift) & 15;
        if (digit || started || shift == 0) { out[(*at)++] = digits[digit]; started = 1; }
    }
}

static void put_str(char *out, unsigned *at, const char *text)
{
    while (*text) out[(*at)++] = *text++;
}

static void expect(int ok, const char *name, unsigned long long detail)
{
    checks++;
    if (ok) return;
    failures++;
    char line[160];
    unsigned at = 0;
    put_str(line, &at, "ntprobe: FAIL ");
    put_str(line, &at, name);
    put_str(line, &at, " detail=");
    put_hex(line, &at, detail);
    line[at++] = '\n';
    line[at] = 0;
    trace(line, at);
}

static volatile LONG apc_runs;
static volatile DWORD apc_thread;
static volatile ULONG_PTR apc_param;

static VOID CALLBACK on_apc(ULONG_PTR param)
{
    apc_param = param;
    apc_thread = GetCurrentThreadId();
    InterlockedIncrement(&apc_runs);
}

static HANDLE worker_event;
static volatile DWORD worker_wait_result;

static DWORD WINAPI worker(LPVOID arg)
{
    (void)arg;
    worker_wait_result = WaitForSingleObjectEx(worker_event, 10000, TRUE);
    return 0;
}

static void check_apc(void)
{
    /* A plain wait does not run an APC; an alertable one does, with WAIT_IO_COMPLETION. */
    apc_runs = 0;
    expect(QueueUserAPC(on_apc, GetCurrentThread(), 5) != 0, "apc.queue-self", GetLastError());
    SleepEx(10, FALSE);
    expect(apc_runs == 0, "apc.plain-sleep-leaves-apc-queued", (unsigned)apc_runs);
    DWORD result = SleepEx(0, TRUE);
    expect(result == WAIT_IO_COMPLETION, "apc.sleepex-result", result);
    expect(apc_runs == 1 && apc_param == 5 && apc_thread == GetCurrentThreadId(),
           "apc.ran-once-on-target-thread", (unsigned long long)apc_param);

    /* Two APCs run in queue order and both run before the wait returns. */
    QueueUserAPC(on_apc, GetCurrentThread(), 6);
    QueueUserAPC(on_apc, GetCurrentThread(), 7);
    apc_runs = 0;
    result = SleepEx(1000, TRUE);
    expect(result == WAIT_IO_COMPLETION, "apc.sleepex-with-queue", result);
    expect(apc_runs == 2 && apc_param == 7, "apc.fifo-and-drain", (unsigned long long)apc_param);

    /* A signaled object wins over a queued APC; the APC stays queued for the next alertable wait. */
    HANDLE signaled = CreateEventW(NULL, TRUE, TRUE, NULL);
    QueueUserAPC(on_apc, GetCurrentThread(), 8);
    apc_runs = 0;
    result = WaitForSingleObjectEx(signaled, 0, TRUE);
    expect(result == WAIT_OBJECT_0, "apc.signaled-wins", result);
    result = SleepEx(0, TRUE);
    expect(result == WAIT_IO_COMPLETION && apc_runs == 1, "apc.deferred-until-next-alertable-wait", result);
    CloseHandle(signaled);

    /* NtTestAlert-style delivery: another thread blocked in an alertable wait is woken by the queue. */
    worker_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    expect(thread != NULL, "apc.create-worker", GetLastError());
    Sleep(100); /* let it block */
    apc_runs = 0;
    expect(QueueUserAPC(on_apc, thread, 9) != 0, "apc.queue-other", GetLastError());
    DWORD joined = WaitForSingleObject(thread, 5000);
    expect(joined == WAIT_OBJECT_0, "apc.worker-woken", joined);
    expect(worker_wait_result == WAIT_IO_COMPLETION, "apc.worker-wait-result", worker_wait_result);
    expect(apc_runs == 1 && apc_param == 9, "apc.ran-on-worker", (unsigned long long)apc_param);
    CloseHandle(thread);
    CloseHandle(worker_event);
}

static volatile LONG suspended_thread_ran;

static DWORD WINAPI suspended_worker(LPVOID arg)
{
    (void)arg;
    InterlockedExchange(&suspended_thread_ran, 1);
    return 7;
}

static void check_thread_suspension(void)
{
    /* CREATE_SUSPENDED is suspend count 1; SuspendThread and ResumeThread return the previous count and the
     * thread runs only when the count reaches 0. */
    suspended_thread_ran = 0;
    HANDLE thread = CreateThread(NULL, 0, suspended_worker, NULL, CREATE_SUSPENDED, NULL);
    expect(thread != NULL, "suspend.create", GetLastError());
    Sleep(50);
    expect(suspended_thread_ran == 0, "suspend.created-suspended-does-not-run", (unsigned)suspended_thread_ran);
    expect(SuspendThread(thread) == 1, "suspend.second-suspend-returns-1", 0);
    expect(ResumeThread(thread) == 2, "suspend.resume-returns-2", 0);
    Sleep(50);
    expect(suspended_thread_ran == 0, "suspend.count-1-still-suspended", (unsigned)suspended_thread_ran);
    expect(ResumeThread(thread) == 1, "suspend.resume-returns-1", 0);
    DWORD joined = WaitForSingleObject(thread, 5000);
    expect(joined == WAIT_OBJECT_0 && suspended_thread_ran == 1, "suspend.runs-at-count-0", joined);
    DWORD code = 0;
    expect(GetExitCodeThread(thread, &code) && code == 7, "suspend.exit-code", code);
    CloseHandle(thread);

    /* A worker created suspended is blocked at count 1 until resumed. */
    DWORD status = SuspendThread(thread);
    (void)status;
    CloseHandle(thread);
}

static volatile LONG ctx_spin_ready, ctx_spin_done;

static DWORD WINAPI spin_context_worker(LPVOID arg)
{
    (void)arg;
    InterlockedExchange(&ctx_spin_ready, 1);
    while (!InterlockedCompareExchange(&ctx_spin_done, 0, 0)) {
        YieldProcessor();
    }
    return 99;
}

static DWORD WINAPI self_suspend_worker(LPVOID ready_ev)
{
    SetEvent((HANDLE)ready_ev);
    DWORD prev = SuspendThread(GetCurrentThread());
    return prev == 0 ? 55 : 1;
}

static void check_thread_suspension_extended(void)
{
    ctx_spin_ready = 0;
    ctx_spin_done = 0;
    HANDLE spin = CreateThread(NULL, 0, spin_context_worker, NULL, 0, NULL);
    expect(spin != NULL, "suspend.spin-create", GetLastError());
    for (int i = 0; i < 200 && !ctx_spin_ready; ++i) Sleep(5);
    expect(ctx_spin_ready == 1, "suspend.spin-ready", (unsigned)ctx_spin_ready);
    expect(SuspendThread(spin) == 0, "suspend.running-returns-0", GetLastError());
    expect(SuspendThread(spin) == 1, "suspend.running-second-returns-1", GetLastError());
    CONTEXT ctx;
    ZeroMemory(&ctx, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    expect(GetThreadContext(spin, &ctx), "context.get-stopped", GetLastError());
    expect(ctx.Rip != 0 && ctx.Rsp != 0, "context.rip-rsp-nonzero", ctx.Rip);
    ctx.R12 = 0x123456789abcdef0ULL;
    expect(SetThreadContext(spin, &ctx), "context.set-stopped", GetLastError());
    CONTEXT verify;
    ZeroMemory(&verify, sizeof verify);
    verify.ContextFlags = CONTEXT_INTEGER;
    expect(GetThreadContext(spin, &verify) && verify.R12 == 0x123456789abcdef0ULL,
           "context.roundtrip-r12", verify.R12);
    expect(ResumeThread(spin) == 2, "suspend.resume-running-2", GetLastError());
    expect(ResumeThread(spin) == 1, "suspend.resume-running-1", GetLastError());
    InterlockedExchange(&ctx_spin_done, 1);
    expect(WaitForSingleObject(spin, 5000) == WAIT_OBJECT_0, "suspend.spin-join", GetLastError());
    DWORD code = 0;
    expect(GetExitCodeThread(spin, &code) && code == 99, "suspend.spin-exit-code", code);
    CloseHandle(spin);

    HANDLE ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE self_t = CreateThread(NULL, 0, self_suspend_worker, ready_ev, 0, NULL);
    expect(self_t != NULL && ready_ev != NULL, "suspend.self-create", GetLastError());
    expect(WaitForSingleObject(ready_ev, 3000) == WAIT_OBJECT_0, "suspend.self-ready", GetLastError());
    Sleep(30);
    expect(ResumeThread(self_t) == 1, "suspend.self-resume-1", GetLastError());
    expect(WaitForSingleObject(self_t, 5000) == WAIT_OBJECT_0, "suspend.self-join", GetLastError());
    code = 0;
    expect(GetExitCodeThread(self_t, &code) && code == 55, "suspend.self-exit-code", code);
    CloseHandle(self_t);
    CloseHandle(ready_ev);
}

static volatile LONG guard_hits;
static PVOID guard_expected_page;

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS info)
{
    if (info->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        if ((ULONG_PTR)info->ExceptionRecord->ExceptionInformation[1] >= (ULONG_PTR)guard_expected_page
            && (ULONG_PTR)info->ExceptionRecord->ExceptionInformation[1] < (ULONG_PTR)guard_expected_page + 4096) {
            InterlockedIncrement(&guard_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef LONG (WINAPI *are_mapped_same_fn)(PVOID, PVOID);

static void check_virtual_memory_features(void)
{
    BYTE *res = (BYTE *)VirtualAlloc(NULL, 64 * 1024, MEM_RESERVE, PAGE_READWRITE);
    expect(res != NULL, "vm.lazy-reserve", GetLastError());
    MEMORY_BASIC_INFORMATION mbi;
    ZeroMemory(&mbi, sizeof mbi);
    expect(VirtualQuery(res, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_RESERVE,
           "vm.query-reserved", mbi.State);

    BYTE *guarded = (BYTE *)VirtualAlloc(res, 4096, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    expect(guarded == res, "vm.commit-guard", GetLastError());
    ZeroMemory(&mbi, sizeof mbi);
    expect(VirtualQuery(guarded, &mbi, sizeof mbi) == sizeof mbi
           && (mbi.Protect & PAGE_GUARD) != 0, "vm.query-guard-armed", mbi.Protect);

    guard_hits = 0;
    guard_expected_page = guarded;
    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);
    *(volatile DWORD *)guarded = 0xCAFEBABEU;
    *(volatile DWORD *)(guarded + 4) = 0x11223344U;
    RemoveVectoredExceptionHandler(veh);
    expect(guard_hits == 1 && *(volatile DWORD *)guarded == 0xCAFEBABEU,
           "vm.guard-oneshot", (unsigned long long)guard_hits);
    VirtualFree(res, 0, MEM_RELEASE);

    BYTE *ww = (BYTE *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    expect(ww != NULL, "vm.write-watch-alloc", GetLastError());
    if (ww) {
        ww[0] = 0x11;
        ww[2 * 4096 + 7] = 0x22;
        PVOID addrs[8];
        ULONG_PTR count = 8;
        DWORD gran = 0;
        expect(GetWriteWatch(0, ww, 4 * 4096, addrs, &count, &gran) == 0
               && count == 2 && gran == 4096 && addrs[0] == ww && addrs[1] == ww + 2 * 4096,
               "vm.write-watch-get", (unsigned long long)count);
        DWORD old_ww_protect = 0;
        const SIZE_T ww_size = 4 * 4096;
        int narrowed = VirtualProtect(ww, ww_size, PAGE_READONLY, &old_ww_protect)
            && old_ww_protect == PAGE_READWRITE;
        expect(narrowed, "vm.write-watch-protect-readonly", old_ww_protect);
        count = 8;
        expect(GetWriteWatch(0, ww, ww_size, addrs, &count, &gran) == 0
               && count == 2 && addrs[0] == ww && addrs[1] == ww + 2 * 4096,
               "vm.write-watch-keeps-dirty-after-protect", (unsigned long long)count);
        int hidden = VirtualProtect(ww, ww_size, PAGE_NOACCESS, &old_ww_protect)
            && old_ww_protect == PAGE_READONLY;
        int restored = VirtualProtect(ww, ww_size, PAGE_READWRITE, &old_ww_protect)
            && old_ww_protect == PAGE_NOACCESS;
        expect(hidden && restored, "vm.write-watch-protect-round-trip", old_ww_protect);
        count = 8;
        expect(GetWriteWatch(0, ww, ww_size, addrs, &count, &gran) == 0
               && count == 2 && addrs[0] == ww && addrs[1] == ww + 2 * 4096,
               "vm.write-watch-keeps-dirty-after-round-trip", (unsigned long long)count);
        count = 8;
        expect(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 4 * 4096, addrs, &count, &gran) == 0
               && count == 2, "vm.write-watch-get-reset", (unsigned long long)count);
        count = 8;
        expect(GetWriteWatch(0, ww, 4 * 4096, addrs, &count, &gran) == 0 && count == 0,
               "vm.write-watch-cleared", (unsigned long long)count);
        // Report a failed protection restore instead of dereferencing a
        // page that may still be PAGE_NOACCESS.
        if (restored) {
            ww[4096 + 3] = 0x33;
            expect(ResetWriteWatch(ww, 4 * 4096) == 0, "vm.write-watch-reset", GetLastError());
            count = 8;
            expect(GetWriteWatch(0, ww, 4 * 4096, addrs, &count, &gran) == 0 && count == 0,
                   "vm.write-watch-reset-cleared", (unsigned long long)count);
        }
        VirtualFree(ww, 0, MEM_RELEASE);
    }

    WCHAR sec_path[MAX_PATH];
    GetEnvironmentVariableW(L"LOCALAPPDATA", sec_path, MAX_PATH);
    lstrcatW(sec_path, L"\\ntprobe-sec.bin");
    HANDLE sf = CreateFileW(sec_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (sf != INVALID_HANDLE_VALUE) {
        BYTE seed[4096];
        ZeroMemory(seed, sizeof seed);
        seed[0] = 'S'; seed[1] = 'H'; seed[2] = 'R';
        DWORD wr = 0;
        WriteFile(sf, seed, sizeof seed, &wr, NULL);
        HANDLE map = CreateFileMappingW(sf, NULL, PAGE_READONLY, 0, sizeof seed, NULL);
        PVOID v1 = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, sizeof seed) : NULL;
        PVOID v2 = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, sizeof seed) : NULL;
        expect(v1 && v2 && ((const BYTE *)v1)[0] == 'S' && ((const BYTE *)v2)[2] == 'R',
               "vm.section-views", GetLastError());
        are_mapped_same_fn same_fn = (are_mapped_same_fn)(void *)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtAreMappedFilesTheSame");
        if (same_fn && v1 && v2) {
            expect(same_fn(v1, v2) == 0, "vm.are-mapped-files-same", 0);
        }
        if (v1) UnmapViewOfFile(v1);
        if (v2) UnmapViewOfFile(v2);
        if (map) CloseHandle(map);
        CloseHandle(sf);
        DeleteFileW(sec_path);
    }
}

static void check_job_and_child_process(void)
{
    WCHAR exe_path[MAX_PATH];
    DWORD len = MAX_PATH;
    expect(QueryFullProcessImageNameW(GetCurrentProcess(), 0, exe_path, &len) && len > 4,
           "proc.self-exe", GetLastError());

    WCHAR cmd_exit[MAX_PATH + 32];
    wsprintfW(cmd_exit, L"\"%ls\" --child-exit", exe_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof si);
    ZeroMemory(&pi, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(exe_path, cmd_exit, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    expect(ok && pi.hProcess && pi.hThread, "proc.create-child-exit", GetLastError());
    if (ok) {
        expect(WaitForSingleObject(pi.hProcess, 8000) == WAIT_OBJECT_0,
               "proc.child-exit-wait", GetLastError());
        DWORD code = 0;
        expect(GetExitCodeProcess(pi.hProcess, &code) && code == 42,
               "proc.child-exit-code", code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    HANDLE job = CreateJobObjectW(NULL, L"ntprobe-job-1");
    expect(job != NULL, "job.create", GetLastError());
    HANDLE job_dup = CreateJobObjectW(NULL, L"ntprobe-job-1");
    expect(job_dup != NULL && GetLastError() == ERROR_ALREADY_EXISTS, "job.create-named-exists", GetLastError());
    if (job_dup) CloseHandle(job_dup);

    BOOL in_job = TRUE;
    expect(IsProcessInJob(GetCurrentProcess(), job, &in_job) && !in_job, "job.self-not-in-job", (unsigned)in_job);

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    ZeroMemory(&limits, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    expect(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits),
           "job.set-kill-on-close", GetLastError());

    WCHAR cmd_job[MAX_PATH + 32];
    wsprintfW(cmd_job, L"\"%ls\" --child-job", exe_path);
    ZeroMemory(&si, sizeof si);
    ZeroMemory(&pi, sizeof pi);
    si.cb = sizeof si;
    ok = CreateProcessW(exe_path, cmd_job, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    expect(ok && pi.hProcess && pi.hThread, "job.create-child-suspended", GetLastError());
    if (ok) {
        expect(AssignProcessToJobObject(job, pi.hProcess), "job.assign", GetLastError());
        in_job = FALSE;
        expect(IsProcessInJob(pi.hProcess, job, &in_job) && in_job, "job.is-process-in-job", (unsigned)in_job);
        expect(ResumeThread(pi.hThread) == 1, "job.resume-child", GetLastError());
        CloseHandle(job);
        job = NULL;
        expect(WaitForSingleObject(pi.hProcess, 8000) == WAIT_OBJECT_0,
               "job.kill-on-close-terminated-child", GetLastError());
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (job) CloseHandle(job);
}

static void check_dir_notify(void)
{
    WCHAR dir_path[MAX_PATH];
    GetEnvironmentVariableW(L"LOCALAPPDATA", dir_path, MAX_PATH);
    lstrcatW(dir_path, L"\\ntprobe-watch");
    CreateDirectoryW(dir_path, NULL);

    HANDLE dir = CreateFileW(
        dir_path,
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        NULL);
    expect(dir != INVALID_HANDLE_VALUE, "notify.open-dir", GetLastError());
    if (dir == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(dir_path);
        return;
    }

    BYTE buf[1024];
    DWORD bytes = 0;
    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = ReadDirectoryChangesW(
        dir, buf, sizeof buf, FALSE,
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
        &bytes, &ov, NULL);
    expect(ok || GetLastError() == ERROR_IO_PENDING, "notify.arm", GetLastError());

    WCHAR file_path[MAX_PATH];
    lstrcpyW(file_path, dir_path);
    lstrcatW(file_path, L"\\hello.txt");
    HANDLE f = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, "hi", 2, &w, NULL);
        /* A durable barrier: on a writable boot disk C: is the data volume,
         * so this is what lets a host-side image check see the C: tree. */
        FlushFileBuffers(f);
        CloseHandle(f);
    }

    expect(WaitForSingleObject(ov.hEvent, 4000) == WAIT_OBJECT_0, "notify.wait-event", GetLastError());
    DWORD got = 0;
    expect(GetOverlappedResult(dir, &ov, &got, FALSE) && got >= sizeof(FILE_NOTIFY_INFORMATION),
           "notify.overlapped-result", got);
    if (got >= sizeof(FILE_NOTIFY_INFORMATION)) {
        FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION *)buf;
        expect(fni->Action == FILE_ACTION_ADDED && fni->FileNameLength >= 18,
               "notify.action-added", fni->Action);
    }

    CloseHandle(ov.hEvent);
    CloseHandle(dir);
    DeleteFileW(file_path);
    RemoveDirectoryW(dir_path);
}

static void check_tokens(void)
{
    HANDLE token = NULL;
    BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_DUPLICATE, &token);
    expect(ok && token, "token.open-process", GetLastError());
    if (!ok) return;

    DWORD needed = 0;
    BYTE buffer[512];
    expect(!GetTokenInformation(token, TokenUser, NULL, 0, &needed)
           && GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed > 0, "token.user-size-probe", GetLastError());
    expect(GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &needed) && ((TOKEN_USER *)buffer)->User.Sid
           && IsValidSid(((TOKEN_USER *)buffer)->User.Sid), "token.user", GetLastError());
    expect(GetTokenInformation(token, TokenGroups, buffer, sizeof buffer, &needed)
           && ((TOKEN_GROUPS *)buffer)->GroupCount >= 1, "token.groups", GetLastError());
    TOKEN_TYPE type = 0;
    GetTokenInformation(token, TokenType, &type, sizeof type, &needed);
    expect(type == TokenPrimary, "token.type-primary", type);

    /* Enabling a privilege the token holds succeeds and shows in the query; an unknown one is not assigned. */
    LUID shutdown;
    expect(LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &shutdown), "token.lookup", GetLastError());
    TOKEN_PRIVILEGES enable = { 1, { { shutdown, SE_PRIVILEGE_ENABLED } } };
    SetLastError(0xdead);
    expect(AdjustTokenPrivileges(token, FALSE, &enable, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
           "token.adjust-enable", GetLastError());
    TOKEN_PRIVILEGES *privileges = (TOKEN_PRIVILEGES *)buffer;
    int enabled = 0;
    if (GetTokenInformation(token, TokenPrivileges, buffer, sizeof buffer, &needed))
        for (DWORD i = 0; i < privileges->PrivilegeCount; ++i)
            if (privileges->Privileges[i].Luid.LowPart == shutdown.LowPart
                && (privileges->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) enabled = 1;
    expect(enabled, "token.privilege-now-enabled", needed);
    TOKEN_PRIVILEGES unknown = { 1, { { { 0x7777, 0 }, SE_PRIVILEGE_ENABLED } } };
    AdjustTokenPrivileges(token, FALSE, &unknown, 0, NULL, NULL);
    expect(GetLastError() == ERROR_NOT_ALL_ASSIGNED, "token.adjust-unknown-not-assigned", GetLastError());
    TOKEN_PRIVILEGES disable = { 1, { { shutdown, 0 } } };
    AdjustTokenPrivileges(token, FALSE, &disable, 0, NULL, NULL);

    HANDLE copy = NULL;
    expect(DuplicateTokenEx(token, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &copy) && copy,
           "token.duplicate-impersonation", GetLastError());
    BOOL member = FALSE;
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = NULL;
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone);
    expect(CheckTokenMembership(copy, everyone, &member) && member, "token.member-of-everyone", GetLastError());
    FreeSid(everyone);
    if (copy) CloseHandle(copy);
    CloseHandle(token);

    HANDLE thread_token = NULL;
    expect(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)
           && GetLastError() == ERROR_NO_TOKEN, "token.thread-has-none", GetLastError());
}

static void check_files(void)
{
    WCHAR path[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
    expect(length > 0 && length < MAX_PATH, "file.module-path", length);
    if (!length || length >= MAX_PATH) return;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    expect(file != INVALID_HANDLE_VALUE, "file.open-self", GetLastError());
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD type = GetFileType(file);
    expect(type == FILE_TYPE_DISK, "file.get-type-disk", type);

    BY_HANDLE_FILE_INFORMATION info;
    expect(GetFileInformationByHandle(file, &info), "file.by-handle-information", GetLastError());
    LARGE_INTEGER size;
    expect(GetFileSizeEx(file, &size) && size.QuadPart == (((long long)info.nFileSizeHigh << 32) | info.nFileSizeLow)
           && size.QuadPart > 0, "file.size-agrees", (unsigned long long)size.QuadPart);
    expect(!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && info.nNumberOfLinks >= 1, "file.attributes", info.dwFileAttributes);
    /* 1970-01-01 is 0x019db1de00000000 in 100 ns units since 1601. */
    expect(info.ftLastWriteTime.dwHighDateTime >= 0x019db1de, "file.write-time-is-1601-based", info.ftLastWriteTime.dwHighDateTime);

    /* A VFS file is not a reparse point and has no compression. */
    DWORD returned = 0;
    BYTE out[64];
    expect(!DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, NULL, 0, out, sizeof out, &returned, NULL)
           && GetLastError() == ERROR_NOT_A_REPARSE_POINT, "fsctl.not-a-reparse-point", GetLastError());
    USHORT compression = 0xffff;
    expect(DeviceIoControl(file, FSCTL_GET_COMPRESSION, NULL, 0, &compression, sizeof compression, &returned, NULL)
           && compression == COMPRESSION_FORMAT_NONE, "fsctl.compression-none", compression);

    /* Nothing is pending to cancel: CancelIo succeeds, CancelIoEx reports not found. */
    expect(CancelIo(file), "io.cancel-io", GetLastError());
    expect(!CancelIoEx(file, NULL) && GetLastError() == ERROR_NOT_FOUND, "io.cancel-io-ex-not-found", GetLastError());

    DWORD serial = 0;
    WCHAR root[MAX_PATH];
    expect(GetVolumePathNameW(path, root, MAX_PATH), "file.volume-path", GetLastError());
    CloseHandle(file);
    (void)serial;

    WCHAR *name = path + length;
    while (name > path && name[-1] != L'\\' && name[-1] != L'/') --name;
    expect(name > path, "file.module-parent", length);
    if (name == path) return;
    if (name != path + 3 || path[1] != L':') name[-1] = 0;
    else *name = 0;

    HANDLE dir = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    expect(dir == INVALID_HANDLE_VALUE, "file.reject-directory-as-file", GetLastError());
    if (dir != INVALID_HANDLE_VALUE) CloseHandle(dir);

    dir = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    expect(dir != INVALID_HANDLE_VALUE, "file.open-directory", GetLastError());
    if (dir != INVALID_HANDLE_VALUE) {
        type = GetFileType(dir);
        expect(type == FILE_TYPE_DISK, "file.get-directory-type-disk", type);
        expect(GetFileInformationByHandle(dir, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
               "file.directory-attributes", GetLastError());
        CloseHandle(dir);
    }
}

typedef LONG (NTAPI *query_resolution_fn)(PULONG, PULONG, PULONG);
typedef LONG (NTAPI *set_resolution_fn)(ULONG, BOOLEAN, PULONG);

static void check_process_and_timer(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    query_resolution_fn query = (query_resolution_fn)(void *)GetProcAddress(ntdll, "NtQueryTimerResolution");
    set_resolution_fn set = (set_resolution_fn)(void *)GetProcAddress(ntdll, "NtSetTimerResolution");
    ULONG min = 0, max = 0, current = 0, actual = 0;
    expect(query && set, "timer.exports", 0);
    if (query && set) {
        expect(query(&min, &max, &current) == 0 && min >= max && max > 0, "timer.query", min);
        expect(set(10000, TRUE, &actual) == 0 && actual == 10000, "timer.set", actual);
        query(&min, &max, &current);
        expect(current == 10000, "timer.query-after-set", current);
        set(10000, FALSE, &actual);
    }

    UINT before = SetErrorMode(SEM_FAILCRITICALERRORS);
    UINT mode = SetErrorMode(before);
    expect(mode == SEM_FAILCRITICALERRORS, "process.error-mode-roundtrip", mode);

    WCHAR image[MAX_PATH];
    DWORD size = MAX_PATH;
    expect(QueryFullProcessImageNameW(GetCurrentProcess(), 0, image, &size) && size > 4, "process.image-name", size);

    PROCESS_MEMORY_COUNTERS counters;
    counters.cb = sizeof counters;
    typedef BOOL (WINAPI *memory_info_fn)(HANDLE, PROCESS_MEMORY_COUNTERS *, DWORD);
    memory_info_fn memory_info = (memory_info_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32GetProcessMemoryInfo");
    expect(memory_info && memory_info(GetCurrentProcess(), &counters, sizeof counters)
           && counters.WorkingSetSize > 0 && counters.PagefileUsage > 0, "process.memory-counters", counters.WorkingSetSize);

    LARGE_INTEGER a, b, frequency;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&a);
    Sleep(20);
    QueryPerformanceCounter(&b);
    long long elapsed_ms = (b.QuadPart - a.QuadPart) * 1000 / frequency.QuadPart;
    expect(elapsed_ms >= 15 && elapsed_ms < 500, "time.qpc-tracks-sleep", (unsigned long long)elapsed_ms);
}

/* The platform profile (assets/ui/bundle/ui.conf) is the single source for what
 * an app can observe about locale, time zone and DPI. These expectations follow
 * the shipped profile: Korean (LCID 0412, ACP/OEMCP 949), KST, 200% display. */
static void check_platform(void)
{
    expect(GetACP() == 949, "platform.acp", GetACP());
    expect(GetOEMCP() == 949, "platform.oemcp", GetOEMCP());
    expect(GetUserDefaultLCID() == 0x0412, "platform.user-lcid", GetUserDefaultLCID());
    expect(GetThreadLocale() == 0x0412, "platform.thread-lcid", GetThreadLocale());
    expect(GetSystemDefaultLCID() == 0x0412, "platform.system-lcid", GetSystemDefaultLCID());

    TIME_ZONE_INFORMATION zone;
    DWORD zone_id = GetTimeZoneInformation(&zone);
    expect(zone_id != TIME_ZONE_ID_INVALID, "platform.tz-query", zone_id);
    expect(zone.Bias == -540, "platform.tz-bias", (unsigned long long)(unsigned)zone.Bias);

    SYSTEMTIME utc, local;
    FILETIME utc_ft, local_ft;
    GetSystemTime(&utc);
    GetLocalTime(&local);
    SystemTimeToFileTime(&utc, &utc_ft);
    SystemTimeToFileTime(&local, &local_ft);
    long long skew = (long long)(((ULARGE_INTEGER){ .LowPart = local_ft.dwLowDateTime, .HighPart = local_ft.dwHighDateTime }).QuadPart
                                 - ((ULARGE_INTEGER){ .LowPart = utc_ft.dwLowDateTime, .HighPart = utc_ft.dwHighDateTime }).QuadPart)
                     / 10000000;
    /* The two reads are a few ms apart, so the offset is KST (+9 h) to the second. */
    expect(skew >= 9 * 3600 - 2 && skew <= 9 * 3600 + 2, "platform.local-time-offset", (unsigned long long)skew);

    HMODULE user32 = LoadLibraryW(L"user32.dll");
    typedef UINT (WINAPI *dpi_fn)(void);
    dpi_fn system_dpi = user32 ? (dpi_fn)(void *)GetProcAddress(user32, "GetDpiForSystem") : 0;
    /* A DPI-unaware process is shown 96 (virtualised); the profile's DPI is
     * what a system-aware one reads. */
    typedef BOOL (WINAPI *aware_fn)(void);
    aware_fn set_aware = user32 ? (aware_fn)(void *)GetProcAddress(user32, "SetProcessDPIAware") : 0;
    expect(set_aware && set_aware(), "platform.set-dpi-aware", 0);
    UINT dpi = system_dpi ? system_dpi() : 0;
    expect(dpi == 192, "platform.system-dpi", dpi);
}

/* Identity and drive C: come from the same profile ([identity], [windows]):
 * the process environment (loaderd), the registry (Ring0 render) and the host
 * directory behind C:\\ (created from the shared layout) must agree. */
static int env_is(const char *name, const char *want)
{
    char value[MAX_PATH];
    DWORD n = GetEnvironmentVariableA(name, value, sizeof value);
    return n > 0 && n < sizeof value && lstrcmpA(value, want) == 0;
}

static void check_identity(void)
{
    expect(env_is("USERNAME", "rustos"), "identity.env-username", 0);
    expect(env_is("COMPUTERNAME", "RUSTOS"), "identity.env-computername", 0);
    expect(env_is("USERPROFILE", "C:\\users\\rustos"), "identity.env-userprofile", 0);
    expect(env_is("APPDATA", "C:\\users\\rustos\\AppData\\Roaming"), "identity.env-appdata", 0);

    char name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = sizeof name;
    expect(GetComputerNameA(name, &size) && lstrcmpA(name, "RUSTOS") == 0, "identity.computer-name", size);

    DWORD attrs = GetFileAttributesA("C:\\users\\rustos\\AppData\\Local");
    expect(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY), "identity.profile-dir", attrs);
    attrs = GetFileAttributesA("C:\\ProgramData");
    expect(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY), "identity.programdata-dir", attrs);
}

/* Drive letters follow what vfsd has mounted: C: always, D:.. one per extra
 * volume or disk. Every reported letter must be a fixed disk with a directory
 * root and take a durable write of its own, so a host-side image check can
 * find the file on the right disk. */
static void check_drives(void)
{
    DWORD map = GetLogicalDrives();
    expect((map & 4) != 0, "drives.c-in-map", map);
    expect(GetDriveTypeA("C:\\") == DRIVE_FIXED, "drives.c-fixed", GetDriveTypeA("C:\\"));
    for (char letter = 'C'; letter <= 'Y'; letter++) {
        if (!(map & (1UL << (letter - 'A')))) continue;
        char root[4] = { letter, ':', '\\', 0 };
        char file[32] = { letter, ':', '\\', 0 };
        lstrcatA(file, "ntprobe-drive.txt");
        expect(GetDriveTypeA(root) == DRIVE_FIXED, "drives.fixed", (unsigned char)letter);
        DWORD attrs = GetFileAttributesA(root);
        expect(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY), "drives.root", attrs);
        /* The step that failed rides in the detail's high bits, and the Win32
         * error in the next byte, so a failure names its own cause. */
        unsigned long long step = 0;
        DWORD err = 0;
        HANDLE f = CreateFileA(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        int ok = f != INVALID_HANDLE_VALUE;
        if (!ok) { step = 1; err = GetLastError(); }
        if (ok) {
            char text[3] = { letter, ':', 0 };
            DWORD io = 0;
            char back[3] = { 0 };
            if (!WriteFile(f, text, 2, &io, NULL) || io != 2) { ok = 0; step = 2; }
            else if (!FlushFileBuffers(f)) { ok = 0; step = 3; }
            else if (SetFilePointer(f, 0, NULL, FILE_BEGIN) != 0) { ok = 0; step = 4; }
            else if (!ReadFile(f, back, 2, &io, NULL) || io != 2) { ok = 0; step = 5; }
            else if (back[0] != letter || back[1] != ':') { ok = 0; step = 6; }
            if (!ok) err = GetLastError();
            CloseHandle(f);
        }
        if (!ok) step |= (unsigned long long)(err & 0xffff) << 8;
        expect(ok, "drives.file", ((unsigned long long)step << 8) | (unsigned char)letter);
        if (ok) {
            char line[] = "ntprobe: drive X: writable\n";
            line[15] = letter;
            trace(line, sizeof line - 1);
        }
    }
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command_line, int show)
{
    (void)instance; (void)previous; (void)show;
    if (command_line && wcsstr(command_line, L"--child-exit")) {
        return 42;
    }
    if (command_line && wcsstr(command_line, L"--child-job")) {
        Sleep(5000);
        return 0;
    }
    trace("ntprobe: stage apc\n", 19);
    check_apc();
    trace("ntprobe: stage suspend\n", 23);
    check_thread_suspension();
    trace("ntprobe: stage suspend_ext\n", 27);
    check_thread_suspension_extended();
    trace("ntprobe: stage tokens\n", 22);
    check_tokens();
    trace("ntprobe: stage files\n", 21);
    check_files();
    trace("ntprobe: stage process_timer\n", 29);
    check_process_and_timer();
    trace("ntprobe: stage platform\n", 24);
    check_platform();
    trace("ntprobe: stage identity\n", 24);
    check_identity();
    trace("ntprobe: stage drives\n", 22);
    check_drives();
    trace("ntprobe: stage vm\n", 18);
    check_virtual_memory_features();
    trace("ntprobe: stage job_proc\n", 24);
    check_job_and_child_process();
    trace("ntprobe: stage dir_notify\n", 26);
    check_dir_notify();

    char line[96];
    unsigned at = 0;
    if (failures == 0) {
        put_str(line, &at, "ntprobe: PASS (");
        put_hex(line, &at, checks);
        put_str(line, &at, " checks)\n");
    } else {
        put_str(line, &at, "ntprobe: FAILED ");
        put_hex(line, &at, failures);
        put_str(line, &at, " of ");
        put_hex(line, &at, checks);
        line[at++] = '\n';
    }
    line[at] = 0;
    trace(line, at);
    return failures ? 1 : 0;
}
