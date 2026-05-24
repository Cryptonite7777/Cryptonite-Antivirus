#include <Windows.h>

#include "StringConvert.h"

std::wstring Utf8ToWString(const std::string& utf8)
{
    if (utf8.empty())
    {
        return L"";
    }

    const int size = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, nullptr, 0);
    if (size <= 0)
    {
        return L"";
    }

    std::wstring result(static_cast<size_t>(size - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, result.data(), size);
    return result;
}

std::string WStringToUtf8(const std::wstring& wide)
{
    if (wide.empty())
    {
        return "";
    }

    const int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (size <= 0)
    {
        return "";
    }

    std::string result(static_cast<size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, result.data(), size, nullptr, nullptr);
    return result;
}
