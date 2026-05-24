#include "DebugLog.h"

#ifdef SetDebugMode

#include <Windows.h>
#include <filesystem>
#include <fstream>

#include "Path.h"
#include "StringConvert.h"

namespace
{
    namespace fs = std::filesystem;
    constexpr wchar_t kDebugLogName[] = L"debug.log";

    static void GetTimeText(std::wstring& text)
    {
        SYSTEMTIME now = {};
        GetLocalTime(&now);

        wchar_t timeText[64] = {};
        swprintf_s(timeText,
                   L"%04u/%02u/%02u %02u:%02u:%02u",
                   now.wYear,
                   now.wMonth,
                   now.wDay,
                   now.wHour,
                   now.wMinute,
                   now.wSecond);

        text += timeText;
    }

}

void InitDevLog()
{
    const fs::path logPath = fs::path(GetAppPaths().reportsDir) / kDebugLogName;
    std::error_code ec;
    fs::create_directories(logPath.parent_path(), ec);

    // 초기화 
    std::wofstream output(logPath, std::ios::trunc); 
    if (!output.is_open()) { return; }

    std::wstring timeText;
    GetTimeText(timeText);

    output << L"Start Cryptonite AntiVirus Debug - " << timeText << L"\n\n";
}

void DevLogBlock(const wchar_t* title, const DevItem* items, int count)
{
    const fs::path logPath = fs::path(GetAppPaths().reportsDir) / kDebugLogName;
    
    // 붙여쓰기
    std::wofstream output(logPath, std::ios::app);
    if (!output.is_open()) { return; }

    std::wstring timeText;
    GetTimeText(timeText);

    output << L"========================================\n";
    output << timeText << L" # [" << title << L"]\n";

    for (int i = 0; i < count; ++i)
    {
        output << items[i].key << L" : " << DevText(items[i].value) << L"\n";
    }
    output << L"========================================\n\n";
}

std::wstring DevText(bool value)
{
    return value ? L"TRUE" : L"FALSE";
}

std::wstring DevText(int value)
{
    return std::to_wstring(value);
}

std::wstring DevText(const char* value)
{
    if (!*value) { return L"-"; }

    return Utf8ToWString(value);
}

std::wstring DevText(const wchar_t* value)
{
    if (!*value) { return L"-"; }

    return value;
}

std::wstring DevText(const std::string& value)
{
    if (value.empty()) { return L"-"; }

    return Utf8ToWString(value);
}

std::wstring DevText(const std::wstring& value)
{
    if (value.empty()) { return L"-"; }

    return value;
}

#endif
