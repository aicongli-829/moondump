// Copyright 2026 aicongli-829
// Licensed under the Apache-2.0
// Build locally with MSVC /O2 /Z7 /link /DEBUG; generated binaries stay in
// testdata/local/ and must never be committed.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <intrin.h>

static int write_dump(EXCEPTION_POINTERS *exception) {
  HANDLE file = CreateFileW(L"testdata\\local\\x64_sample.dmp", GENERIC_WRITE,
                            0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE) return EXCEPTION_EXECUTE_HANDLER;
  MINIDUMP_EXCEPTION_INFORMATION info;
  info.ThreadId = GetCurrentThreadId();
  info.ExceptionPointers = exception;
  info.ClientPointers = FALSE;
  MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                    MiniDumpNormal, &info, NULL, NULL);
  CloseHandle(file);
  return EXCEPTION_EXECUTE_HANDLER;
}

__declspec(noinline) static int inner(int value) {
  volatile int local[16];
  for (int i = 0; i < 16; ++i) local[i] = value + i;
  __debugbreak();
  return local[value & 15];
}

__declspec(noinline) static int outer(int value) {
  return inner(value + 1) + value;
}

int main(void) {
  __try {
    return outer(5);
  } __except (write_dump(GetExceptionInformation())) {
    return 0;
  }
}
