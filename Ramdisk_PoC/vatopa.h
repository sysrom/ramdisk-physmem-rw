#pragma once

#include <windows.h>

BOOL VaToPaInitialize(void);
ULONGLONG VaToPaTranslate(ULONGLONG virtualAddress);
void VaToPaCleanup(void);
