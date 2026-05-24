#include <Windows.h>
#include <ShlObj.h>
#include <shlobj_core.h>

#include "ConfigData.h"
#include "Path.h"

#pragma comment(lib, "Shell32.lib")

namespace
{
    AppPaths gPaths = {};

    static bool CreateDirectoryPath(const std::wstring& path)
    {
        const int result = SHCreateDirectoryExW(NULL, path.c_str(), NULL);
        return result == ERROR_SUCCESS || result == ERROR_FILE_EXISTS || result == ERROR_ALREADY_EXISTS;
    }

    static std::wstring GetProcessDirectory()
    {
        wchar_t buffer[MAX_PATH] = {};
        GetModuleFileNameW(NULL, buffer, MAX_PATH);

        std::wstring modulePath = buffer;
        const size_t pos = modulePath.find_last_of(L"\\/");
        if (pos == std::wstring::npos)
        {
            return modulePath;
        }

        return modulePath.substr(0, pos);
    }

    static void BuildAppPaths(const std::wstring& programFilesPath, const std::wstring& programDataPath)
    {
        gPaths.programFilesDir = programFilesPath;                                                        // C:\Program Files\CryptoniteAV
        gPaths.programDataDir = programDataPath;                                                          // C:\ProgramData\CryptoniteAV
        gPaths.configDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kConfigDir;                  // C:\ProgramData\CryptoniteAV\config
        gPaths.rulesDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kRulesDir;                    // C:\ProgramData\CryptoniteAV\rules
        gPaths.cacheDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kCacheDir;                    // C:\ProgramData\CryptoniteAV\cache
        gPaths.reportsDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kReportsDir;                // C:\ProgramData\CryptoniteAV\reports
        gPaths.settingJsonPath = gPaths.configDir + L"\\" + ConfigData::Path::kSettingFile;               // C:\ProgramData\CryptoniteAV\config\setting.json
        gPaths.stagingDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kStagingDir;                // C:\ProgramData\CryptoniteAV\staging
        gPaths.stagingRulesDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kStagingRulesDir;      // C:\ProgramData\CryptoniteAV\staging\rules
        gPaths.stagingAppDir = gPaths.programDataDir + L"\\" + ConfigData::Path::kStagingAppDir;          // C:\ProgramData\CryptoniteAV\staging\app
    }

    static void AddQuickScanPaths(std::vector<std::wstring>& paths)
    {
        const KNOWNFOLDERID* quickFolders[] =
        {
            &FOLDERID_Downloads,
            &FOLDERID_Desktop,
            &FOLDERID_ProgramData,
            &FOLDERID_Startup,
            &FOLDERID_LocalAppData,
            &FOLDERID_RoamingAppData,
        };

        PWSTR folderPath = NULL;
        for (int i = 0; i < _countof(quickFolders); ++i)
        {
            const HRESULT hr = SHGetKnownFolderPath(*quickFolders[i], KF_FLAG_DEFAULT, NULL, &folderPath);
            if (FAILED(hr))
            {
                if (folderPath)
                {
                    CoTaskMemFree(folderPath);
                    folderPath = NULL;
                }
                continue;
            }

            if (*quickFolders[i] == FOLDERID_LocalAppData)
            {
                paths.push_back(std::wstring(folderPath) + L"\\Temp");
            }
            else
            {
                paths.push_back(folderPath);
            }

            CoTaskMemFree(folderPath);
            folderPath = NULL;
        }
    }

    static void AddBasicScanPaths(std::vector<std::wstring>& paths)
    {
        AddQuickScanPaths(paths);

        wchar_t windowsDir[MAX_PATH] = {};
        if (GetWindowsDirectoryW(windowsDir, MAX_PATH))
        {
            paths.push_back(std::wstring(windowsDir) + L"\\Temp");
        }

        if (!gPaths.system32Dir.empty())
        {
            paths.push_back(gPaths.system32Dir);
        }

        if (!gPaths.sysWow64Dir.empty())
        {
            paths.push_back(gPaths.sysWow64Dir);
        }
    }

    static void AddFullScanPaths(std::vector<std::wstring>& paths)
    {
        wchar_t drives[128] = {};
        const DWORD result = GetLogicalDriveStringsW(_countof(drives), drives);
        if (result == 0)
        {
            return;
        }

        wchar_t* drive = drives;
        while (*drive)
        {
            paths.push_back(drive);
            drive += wcslen(drive) + 1;
        }
    }
}

Status InitPaths()
{
    PWSTR programDataPath = NULL;
    const HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, NULL, &programDataPath);
    if (FAILED(hr) || !programDataPath)
    {
        return ErrorStatus(ErrorCode::PathInitFailed, "program data path load failed");
    }

    const std::wstring programFilesDir = GetProcessDirectory();
    const std::wstring programDataDir = programDataPath;
    CoTaskMemFree(programDataPath);

    BuildAppPaths(programFilesDir, programDataDir + L"\\" + ConfigData::Path::kProduct);

    wchar_t systemDir[MAX_PATH] = {};
    if (GetSystemDirectoryW(systemDir, MAX_PATH))
    {
        gPaths.system32Dir = systemDir;
    }

    wchar_t wowDir[MAX_PATH] = {};
    if (GetSystemWow64DirectoryW(wowDir, MAX_PATH))
    {
        gPaths.sysWow64Dir = wowDir;
    }

    if (!CreateDirectoryPath(gPaths.programDataDir)) return ErrorStatus(ErrorCode::PathInitFailed, "program data directory create failed");
    if (!CreateDirectoryPath(gPaths.configDir)) return ErrorStatus(ErrorCode::PathInitFailed, "config directory create failed");
    if (!CreateDirectoryPath(gPaths.rulesDir)) return ErrorStatus(ErrorCode::PathInitFailed, "rules directory create failed");
    if (!CreateDirectoryPath(gPaths.cacheDir)) return ErrorStatus(ErrorCode::PathInitFailed, "cache directory create failed");
    if (!CreateDirectoryPath(gPaths.reportsDir)) return ErrorStatus(ErrorCode::PathInitFailed, "reports directory create failed");

    return OkStatus();
}

const AppPaths& GetAppPaths()
{
    return gPaths;
}

std::wstring GetRulePath(const wchar_t* dirName)
{
    if (!dirName || !*dirName)
    {
        return GetAppPaths().rulesDir;
    }

    return GetAppPaths().rulesDir + L"\\" + dirName;
}

std::wstring GetCachePath(const wchar_t* fileName)
{
    if (!fileName || !*fileName)
    {
        return GetAppPaths().cacheDir;
    }

    return GetAppPaths().cacheDir + L"\\" + fileName;
}

std::vector<std::wstring> BuildScanPaths(ScanMode mode)
{
    std::vector<std::wstring> paths;

    switch (mode)
    {
    case ScanMode::Quick:
        AddQuickScanPaths(paths);
        break;
    case ScanMode::Basic:
        AddBasicScanPaths(paths);
        break;
    case ScanMode::Full:
        AddFullScanPaths(paths);
        break;
    default:
        break;
    }

    return paths;
}



