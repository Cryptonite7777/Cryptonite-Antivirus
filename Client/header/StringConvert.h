#pragma once
#include <string>

std::wstring Utf8ToWString(const std::string& utf8);
std::string WStringToUtf8(const std::wstring& wide);
