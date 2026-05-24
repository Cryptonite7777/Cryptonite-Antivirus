#pragma once

#include <string>
#include <vector>

#include "AppStatus.h"
#include "ScanTypes.h"

struct AppPaths
{
    std::wstring programFilesDir;
    std::wstring programDataDir;
    std::wstring configDir;
    std::wstring rulesDir;
    std::wstring cacheDir;
    std::wstring reportsDir;
    std::wstring system32Dir;
    std::wstring sysWow64Dir;
    std::wstring settingJsonPath;
    std::wstring stagingDir;
    std::wstring stagingRulesDir;
    std::wstring stagingAppDir;
};

Status InitPaths();
const AppPaths& GetAppPaths();
std::wstring GetRulePath(const wchar_t* dirName);
std::wstring GetCachePath(const wchar_t* fileName);
std::vector<std::wstring> BuildScanPaths(ScanMode mode);





