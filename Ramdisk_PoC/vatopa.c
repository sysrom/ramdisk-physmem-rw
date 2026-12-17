#include "vatopa.h"
#include <stdio.h>
#include <stdlib.h>

#define SUPERFETCH_DEFAULT_VERSION 45
#define SUPERFETCH_MAGIC 0x6B756843
#define PFN_QUERY_CHUNK 0x40000ULL
#define SYSTEM_SUPERFETCH_INFORMATION 79
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define PAGE_SIZE 0x1000ULL
#define MAX_MEMORY_RANGES_BUFFER (64UL * 1024UL * 1024UL)

typedef enum _SUPERFETCH_INFORMATION_CLASS
{
    SuperfetchPfnQuery = 6,
    SuperfetchMemoryRangesQuery = 17
} SUPERFETCH_INFORMATION_CLASS;

typedef struct _SUPERFETCH_INFORMATION
{
    ULONG Version;
    ULONG Magic;
    SUPERFETCH_INFORMATION_CLASS InfoClass;
    PVOID Data;
    ULONG Length;
} SUPERFETCH_INFORMATION, *PSUPERFETCH_INFORMATION;

typedef struct _MEMORY_FRAME_INFORMATION
{
    ULONGLONG UseDescription : 4;
    ULONGLONG ListDescription : 3;
    ULONGLONG Reserved0 : 1;
    ULONGLONG Pinned : 1;
    ULONGLONG DontUse : 48;
    ULONGLONG Priority : 3;
    ULONGLONG Reserved : 4;
} MEMORY_FRAME_INFORMATION, *PMEMORY_FRAME_INFORMATION;

typedef struct _FILEOFFSET_INFORMATION
{
    ULONGLONG DontUse : 9;
    ULONGLONG Offset : 48;
    ULONGLONG Reserved : 7;
} FILEOFFSET_INFORMATION, *PFILEOFFSET_INFORMATION;

typedef struct _PAGEDIR_INFORMATION
{
    ULONGLONG DontUse : 9;
    ULONGLONG PageDirectoryBase : 48;
    ULONGLONG Reserved : 7;
} PAGEDIR_INFORMATION, *PPAGEDIR_INFORMATION;

typedef struct _UNIQUE_PROCESS_INFORMATION
{
    ULONGLONG DontUse : 9;
    ULONGLONG UniqueProcessKey : 48;
    ULONGLONG Reserved : 7;
} UNIQUE_PROCESS_INFORMATION, *PUNIQUE_PROCESS_INFORMATION;

typedef struct _MMPFN_IDENTITY
{
    union
    {
        MEMORY_FRAME_INFORMATION e1;
        FILEOFFSET_INFORMATION e2;
        PAGEDIR_INFORMATION e3;
        UNIQUE_PROCESS_INFORMATION e4;
    } u1;
    SIZE_T PageFrameIndex;
    union
    {
        struct
        {
            ULONG Image : 1;
            ULONG Mismatch : 1;
        } e1;
        PVOID FileObject;
        PVOID UniqueFileObjectKey;
        PVOID ProtoPteAddress;
        PVOID VirtualAddress;
    } u2;
} MMPFN_IDENTITY, *PMMPFN_IDENTITY;

typedef struct _SYSTEM_MEMORY_LIST_INFORMATION_SPF
{
    SIZE_T ZeroPageCount;
    SIZE_T FreePageCount;
    SIZE_T ModifiedPageCount;
    SIZE_T ModifiedNoWritePageCount;
    SIZE_T BadPageCount;
    SIZE_T PageCountByPriority[8];
    SIZE_T RepurposedPagesByPriority[8];
    ULONG_PTR ModifiedPageCountPageFile;
} SYSTEM_MEMORY_LIST_INFORMATION_SPF, *PSYSTEM_MEMORY_LIST_INFORMATION_SPF;

typedef struct _PF_PFN_PRIO_REQUEST
{
    ULONG Version;
    ULONG RequestFlags;
    SIZE_T PfnCount;
    SYSTEM_MEMORY_LIST_INFORMATION_SPF MemInfo;
    MMPFN_IDENTITY PageData[ANYSIZE_ARRAY];
} PF_PFN_PRIO_REQUEST, *PPF_PFN_PRIO_REQUEST;

typedef struct _PF_PHYSICAL_MEMORY_RANGE
{
    ULONG_PTR BasePfn;
    ULONG_PTR PageCount;
} PF_PHYSICAL_MEMORY_RANGE, *PPF_PHYSICAL_MEMORY_RANGE;

#pragma warning(push)
#pragma warning(disable : 4324)
typedef struct __declspec(align(8)) _PF_MEMORY_RANGE_INFO_V1
{
    ULONG Version;
    ULONG RangeCount;
    ULONG Reserved;
    PF_PHYSICAL_MEMORY_RANGE Ranges[ANYSIZE_ARRAY];
} PF_MEMORY_RANGE_INFO_V1, *PPF_MEMORY_RANGE_INFO_V1;

typedef struct __declspec(align(8)) _PF_MEMORY_RANGE_INFO_V2
{
    ULONG Version;
    ULONG Flags;
    ULONG RangeCount;
    PF_PHYSICAL_MEMORY_RANGE Ranges[ANYSIZE_ARRAY];
} PF_MEMORY_RANGE_INFO_V2, *PPF_MEMORY_RANGE_INFO_V2;
#pragma warning(pop)

typedef NTSTATUS(NTAPI* NT_QUERY_SYSTEM_INFORMATION)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

typedef struct _TRANSLATION_ENTRY
{
    ULONGLONG VirtualPage;
    ULONGLONG PhysicalPage;
} TRANSLATION_ENTRY, *PTRANSLATION_ENTRY;

static NT_QUERY_SYSTEM_INFORMATION NtQuerySystemInformation = NULL;
static PTRANSLATION_ENTRY TranslationTable = NULL;
static SIZE_T TranslationCount = 0;
static ULONG SuperfetchVersion = SUPERFETCH_DEFAULT_VERSION;

static NTSTATUS SuperfetchQuery(
    SUPERFETCH_INFORMATION_CLASS infoClass,
    PVOID buffer,
    ULONG length,
    PULONG returnLength)
{
    SUPERFETCH_INFORMATION request;

    ZeroMemory(&request, sizeof(request));
    request.Version = SuperfetchVersion;
    request.Magic = SUPERFETCH_MAGIC;
    request.InfoClass = infoClass;
    request.Data = buffer;
    request.Length = length;

    return NtQuerySystemInformation(
        SYSTEM_SUPERFETCH_INFORMATION,
        &request,
        sizeof(request),
        returnLength);
}

static NTSTATUS QueryMemoryRangesProbe(
    ULONG version,
    PULONG requiredLength,
    PULONG rangeCount,
    PPF_PHYSICAL_MEMORY_RANGE singleRange)
{
    NTSTATUS status;

    *rangeCount = 0;
    if (version == 2)
    {
        PF_MEMORY_RANGE_INFO_V2 probe;
        ZeroMemory(&probe, sizeof(probe));
        probe.Version = 2;
        status = SuperfetchQuery(SuperfetchMemoryRangesQuery, &probe, sizeof(probe), requiredLength);
        if (status >= 0)
        {
            *rangeCount = probe.RangeCount;
            if (probe.RangeCount == 1 && singleRange != NULL)
            {
                *singleRange = probe.Ranges[0];
            }
        }
    }
    else
    {
        PF_MEMORY_RANGE_INFO_V1 probe;
        ZeroMemory(&probe, sizeof(probe));
        probe.Version = 1;
        status = SuperfetchQuery(SuperfetchMemoryRangesQuery, &probe, sizeof(probe), requiredLength);
        if (status >= 0)
        {
            *rangeCount = probe.RangeCount;
            if (probe.RangeCount == 1 && singleRange != NULL)
            {
                *singleRange = probe.Ranges[0];
            }
        }
    }

    return status;
}

static BOOL ResolveSuperfetchVersion(void)
{
    static const ULONG candidates[] =
        { 45, 46, 47, 48, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30 };

    for (ULONG i = 0; i < ARRAYSIZE(candidates); i++)
    {
        ULONG requiredLength = 0;
        ULONG rangeCount;
        NTSTATUS status;

        SuperfetchVersion = candidates[i];
        status = QueryMemoryRangesProbe(2, &requiredLength, &rangeCount, NULL);
        if (status != STATUS_BUFFER_TOO_SMALL && status < 0)
        {
            requiredLength = 0;
            status = QueryMemoryRangesProbe(1, &requiredLength, &rangeCount, NULL);
        }

        if (status == STATUS_BUFFER_TOO_SMALL || status >= 0)
        {
            printf("[i] Superfetch protocol version: %lu\n", SuperfetchVersion);
            return TRUE;
        }
    }

    return FALSE;
}

static BOOL CopyMemoryRanges(
    PVOID buffer,
    ULONG version,
    ULONG bufferLength,
    PPF_PHYSICAL_MEMORY_RANGE* ranges,
    PULONG rangeCount)
{
    ULONG count;
    SIZE_T headerSize;
    PPF_PHYSICAL_MEMORY_RANGE output;

    if (version == 2)
    {
        PPF_MEMORY_RANGE_INFO_V2 info = (PPF_MEMORY_RANGE_INFO_V2)buffer;
        count = info->RangeCount;
        headerSize = FIELD_OFFSET(PF_MEMORY_RANGE_INFO_V2, Ranges);
    }
    else
    {
        PPF_MEMORY_RANGE_INFO_V1 info = (PPF_MEMORY_RANGE_INFO_V1)buffer;
        count = info->RangeCount;
        headerSize = FIELD_OFFSET(PF_MEMORY_RANGE_INFO_V1, Ranges);
    }

    if (bufferLength < headerSize || count == 0 ||
        count > (bufferLength - headerSize) / sizeof(PF_PHYSICAL_MEMORY_RANGE))
    {
        return FALSE;
    }

    output = (PPF_PHYSICAL_MEMORY_RANGE)malloc((SIZE_T)count * sizeof(PF_PHYSICAL_MEMORY_RANGE));
    if (output == NULL)
    {
        return FALSE;
    }

    if (version == 2)
    {
        memcpy(output, ((PPF_MEMORY_RANGE_INFO_V2)buffer)->Ranges, (SIZE_T)count * sizeof(*output));
    }
    else
    {
        memcpy(output, ((PPF_MEMORY_RANGE_INFO_V1)buffer)->Ranges, (SIZE_T)count * sizeof(*output));
    }

    *ranges = output;
    *rangeCount = count;
    return TRUE;
}

static BOOL QueryMemoryRanges(PPF_PHYSICAL_MEMORY_RANGE* ranges, PULONG rangeCount)
{
    *ranges = NULL;
    *rangeCount = 0;

    for (ULONG version = 2; version != 0; version--)
    {
        ULONG requiredLength = 0;
        ULONG probeCount = 0;
        PF_PHYSICAL_MEMORY_RANGE probeRange;
        NTSTATUS status = QueryMemoryRangesProbe(version, &requiredLength, &probeCount, &probeRange);
        PVOID buffer;
        SIZE_T minimumSize;

        if (status >= 0)
        {
            if (probeCount != 1)
            {
                continue;
            }

            *ranges = (PPF_PHYSICAL_MEMORY_RANGE)malloc(sizeof(PF_PHYSICAL_MEMORY_RANGE));
            if (*ranges == NULL)
            {
                return FALSE;
            }

            (*ranges)[0] = probeRange;
            *rangeCount = 1;
            return TRUE;
        }

        if (status != STATUS_BUFFER_TOO_SMALL || requiredLength == 0 ||
            requiredLength > MAX_MEMORY_RANGES_BUFFER)
        {
            continue;
        }

        minimumSize = version == 2 ? sizeof(PF_MEMORY_RANGE_INFO_V2) : sizeof(PF_MEMORY_RANGE_INFO_V1);
        if (requiredLength < minimumSize)
        {
            continue;
        }

        buffer = calloc(1, requiredLength);
        if (buffer == NULL)
        {
            return FALSE;
        }

        if (version == 2)
        {
            ((PPF_MEMORY_RANGE_INFO_V2)buffer)->Version = 2;
        }
        else
        {
            ((PPF_MEMORY_RANGE_INFO_V1)buffer)->Version = 1;
        }

        status = SuperfetchQuery(SuperfetchMemoryRangesQuery, buffer, requiredLength, NULL);
        if (status >= 0 && CopyMemoryRanges(buffer, version, requiredLength, ranges, rangeCount))
        {
            free(buffer);
            return TRUE;
        }

        free(buffer);
    }

    return FALSE;
}

static BOOL EnablePrivilege(PCSTR privilegeName)
{
    HANDLE token = NULL;
    TOKEN_PRIVILEGES privileges;
    LUID luid;
    BOOL result = FALSE;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
    {
        return FALSE;
    }

    if (!LookupPrivilegeValueA(NULL, privilegeName, &luid))
    {
        goto Exit;
    }

    ZeroMemory(&privileges, sizeof(privileges));
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    SetLastError(ERROR_SUCCESS);
    result = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL) &&
        GetLastError() == ERROR_SUCCESS;

Exit:
    CloseHandle(token);
    return result;
}

static int __cdecl CompareTranslations(const void* left, const void* right)
{
    ULONGLONG leftPage = ((const TRANSLATION_ENTRY*)left)->VirtualPage;
    ULONGLONG rightPage = ((const TRANSLATION_ENTRY*)right)->VirtualPage;

    return leftPage < rightPage ? -1 : leftPage > rightPage ? 1 : 0;
}

BOOL VaToPaInitialize(void)
{
    PPF_PHYSICAL_MEMORY_RANGE ranges = NULL;
    ULONG rangeCount = 0;
    ULONGLONG totalPages = 0;
    HMODULE ntdll;

    VaToPaCleanup();

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL)
    {
        return FALSE;
    }

    NtQuerySystemInformation =
        (NT_QUERY_SYSTEM_INFORMATION)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (NtQuerySystemInformation == NULL)
    {
        fputs("[-] NtQuerySystemInformation not found\n", stderr);
        return FALSE;
    }

    if (!EnablePrivilege(SE_PROF_SINGLE_PROCESS_NAME) || !EnablePrivilege(SE_DEBUG_NAME))
    {
        fputs("[-] Required privileges could not be enabled\n", stderr);
        return FALSE;
    }

    if (!ResolveSuperfetchVersion())
    {
        fputs("[-] No supported Superfetch protocol version found\n", stderr);
        return FALSE;
    }

    if (!QueryMemoryRanges(&ranges, &rangeCount))
    {
        fputs("[-] Superfetch memory range query failed\n", stderr);
        return FALSE;
    }

    for (ULONG i = 0; i < rangeCount; i++)
    {
        if ((ULONGLONG)ranges[i].PageCount > ~(ULONGLONG)0 - totalPages)
        {
            free(ranges);
            return FALSE;
        }
        totalPages += ranges[i].PageCount;
    }

    printf("[i] Physical ranges: %lu; pages: %llu\n", rangeCount, totalPages);
    if (totalPages == 0 || totalPages > ((SIZE_T)-1) / sizeof(TRANSLATION_ENTRY))
    {
        free(ranges);
        return FALSE;
    }

    TranslationTable = (PTRANSLATION_ENTRY)malloc((SIZE_T)totalPages * sizeof(TRANSLATION_ENTRY));
    if (TranslationTable == NULL)
    {
        free(ranges);
        return FALSE;
    }

    for (ULONG i = 0; i < rangeCount; i++)
    {
        ULONGLONG basePfn = ranges[i].BasePfn;
        ULONGLONG remaining = ranges[i].PageCount;

        while (remaining != 0)
        {
            ULONGLONG chunkPages = remaining > PFN_QUERY_CHUNK ? PFN_QUERY_CHUNK : remaining;
            SIZE_T bufferSize = sizeof(PF_PFN_PRIO_REQUEST) + (SIZE_T)chunkPages * sizeof(MMPFN_IDENTITY);
            PPF_PFN_PRIO_REQUEST request;

            if (bufferSize > 0xFFFFFFFFUL)
            {
                goto QueryFailed;
            }

            request = (PPF_PFN_PRIO_REQUEST)calloc(1, bufferSize);
            if (request == NULL)
            {
                goto QueryFailed;
            }

            request->Version = 1;
            request->RequestFlags = 1;
            request->PfnCount = (SIZE_T)chunkPages;

            for (ULONGLONG j = 0; j < chunkPages; j++)
            {
                request->PageData[j].PageFrameIndex = (SIZE_T)(basePfn + j);
            }

            if (SuperfetchQuery(SuperfetchPfnQuery, request, (ULONG)bufferSize, NULL) < 0)
            {
                free(request);
                goto QueryFailed;
            }

            for (ULONGLONG j = 0; j < chunkPages; j++)
            {
                ULONGLONG virtualAddress = (ULONGLONG)request->PageData[j].u2.VirtualAddress;
                if (virtualAddress != 0)
                {
                    TranslationTable[TranslationCount].VirtualPage = virtualAddress & ~(PAGE_SIZE - 1);
                    TranslationTable[TranslationCount].PhysicalPage = (basePfn + j) << 12;
                    TranslationCount++;
                }
            }

            free(request);
            basePfn += chunkPages;
            remaining -= chunkPages;
        }
    }

    free(ranges);
    qsort(TranslationTable, TranslationCount, sizeof(TRANSLATION_ENTRY), CompareTranslations);
    printf("[i] Cached VA->PA translations: %llu\n", (ULONGLONG)TranslationCount);
    return TRUE;

QueryFailed:
    free(ranges);
    VaToPaCleanup();
    fputs("[-] Superfetch PFN query failed\n", stderr);
    return FALSE;
}

ULONGLONG VaToPaTranslate(ULONGLONG virtualAddress)
{
    TRANSLATION_ENTRY key;
    PTRANSLATION_ENTRY entry;

    if (TranslationTable == NULL || TranslationCount == 0)
    {
        return 0;
    }

    key.VirtualPage = virtualAddress & ~(PAGE_SIZE - 1);
    key.PhysicalPage = 0;
    entry = (PTRANSLATION_ENTRY)bsearch(
        &key,
        TranslationTable,
        TranslationCount,
        sizeof(TRANSLATION_ENTRY),
        CompareTranslations);

    return entry == NULL ? 0 : entry->PhysicalPage + (virtualAddress & (PAGE_SIZE - 1));
}

void VaToPaCleanup(void)
{
    free(TranslationTable);
    TranslationTable = NULL;
    TranslationCount = 0;
    SuperfetchVersion = SUPERFETCH_DEFAULT_VERSION;
}
