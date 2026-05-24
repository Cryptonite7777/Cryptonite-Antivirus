#include "UpdateAppService.h"

#include <Windows.h>
#include <shellapi.h>

#include "ConfigData.h"
#include "SecurityUtils.h"
#include "UpdatePlanner.h"
#include "UpdateStorage.h"
#include "SettingData.h"
#include "JsonIO.h"
#include "WinHttpClient.h"
#include "Path.h"
#include "StringConvert.h"

#pragma comment(lib, "Shell32.lib")


static Status DownloadApp(WinHttpClient& httpClient, const Package& appPackage, const std::wstring& zipPath)
{
    DownloadTokenResult downloadToken = httpClient.RequestDownloadToken(appPackage.fileId);
    if (!downloadToken.status.ok)
    {
        return downloadToken.status;
    }

    return httpClient.DownloadFile(downloadToken.token, zipPath);
}

static Status VerifyAppHash(const std::wstring& zipPath, const std::string& expectedHash)
{
    std::string actualHash;
    Status status = CalculateFileSha256(zipPath, actualHash);
    if (!status.ok)
    {
        return status;
    }

    if (actualHash != expectedHash)
    {
        return ErrorStatus(ErrorCode::ZipHashMismatch, "app package hash mismatch");
    }

    return OkStatus();
}

static Status VerifyAppExeHash(const std::wstring& tempDir, const Package& appPackage)
{
    std::wstring appPath = tempDir + L"\\" + ConfigData::Update::kAppExe;
    if (!UpdateStorage::FileExists(appPath))
    {
        return ErrorStatus(ErrorCode::EntryHashMismatch, "app executable missing");
    }

    std::string actualHash;
    Status status = CalculateFileSha256(appPath, actualHash);
    if (!status.ok)
    {
        return status;
    }

    if (actualHash != appPackage.entrySha256)
    {
        return ErrorStatus(ErrorCode::EntryHashMismatch, "app executable hash mismatch");
    }

    return OkStatus();
}

static Status RunUpdater(const std::wstring& tempDir, const std::string& newVersion)
{
    std::wstring updaterPath = GetAppPaths().programFilesDir + L"\\Updater.exe";
    if (!UpdateStorage::FileExists(updaterPath))
    {
        return ErrorStatus(ErrorCode::UpdaterLaunchFailed, "updater missing");
    }

    std::wstring updateArg;
    if (!LoadText(ConfigData::EncApp::kUpdateArg, sizeof(ConfigData::EncApp::kUpdateArg), updateArg))
    {
        return ErrorStatus(ErrorCode::UpdaterLaunchFailed, "update argument load failed");
    }

    std::wstring updaterArgs =
        updateArg + L" \"" +
        tempDir +
        L"\" \"" +
        GetAppPaths().programFilesDir +
        L"\" \"" +
        GetAppPaths().settingJsonPath +
        L"\" \"" +
        Utf8ToWString(newVersion) +
        L"\" " +
        std::to_wstring(GetCurrentProcessId());
    ClearText(updateArg);

    HINSTANCE result = ShellExecuteW(
        NULL,
        L"runas",
        updaterPath.c_str(),
        updaterArgs.c_str(),
        GetAppPaths().programFilesDir.c_str(),
        SW_SHOWDEFAULT);

    if ((INT_PTR)result <= 32)
    {
        ClearText(updaterArgs);
        return ErrorStatus(ErrorCode::UpdaterLaunchFailed, "updater launch failed");
    }

    ClearText(updaterArgs);
    return OkStatus();
}

namespace UpdateAppService
{
    UpdateResult Run(WinHttpClient& httpClient, const Package& appPackage, SettingData& userData)
    {
        UpdateResult result = {};
        result.status = OkStatus();
        result.exitFlag = false;

        const bool needAppUpdate = UpdatePlanner::CheckVersion(userData.appVersion, appPackage.version);
        const bool forceUpdate = UpdatePlanner::CheckVersion(userData.appVersion, appPackage.minClientVersion);

        if (!needAppUpdate)
        {
            return result;
        }

        if (!forceUpdate && userData.skippedAppVersion == appPackage.version)
        {
            return result;
        }

        if (!forceUpdate)
        {
            int choice = MessageBoxW(
                NULL,
                L"새 버전이 준비되었습니다.\n지금 업데이트하고 다시 시작하시겠습니까?",
                L"CryptoniteAV Update",
                MB_ICONQUESTION | MB_YESNO);

            if (choice != IDYES)
            {
                userData.skippedAppVersion = appPackage.version;
                SaveSettingData(userData);
                return result;
            }
        }
        else
        {
            int choice = MessageBoxW(
                NULL,
                L"현재 프로그램은 업데이트 후 사용할 수 있습니다.\n지금 업데이트 하시겠습니까?",
                L"CryptoniteAV Update",
                MB_ICONWARNING | MB_YESNO);

            if (choice != IDYES)
            {
                result.exitFlag = true;
                return result;
            }
        }

        Status status = UpdateStorage::DeleteDir(GetAppPaths().stagingAppDir);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = UpdateStorage::CreateDir(GetAppPaths().stagingAppDir);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        const std::wstring appZipPath = GetAppPaths().stagingAppDir + L"\\" + ConfigData::Update::kAppZip;
        const std::wstring appTempPath = GetAppPaths().stagingAppDir + L"\\" + ConfigData::Update::kTempDir;

        status = DownloadApp(httpClient, appPackage, appZipPath);
        if (!status.ok)
        {
            result.status = ErrorStatus(ErrorCode::AppUpdateFailed, "app download failed");
            return result;
        }

        status = VerifyAppHash(appZipPath, appPackage.sha256);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = UpdateStorage::DeleteDir(appTempPath);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = UpdateStorage::CreateDir(appTempPath);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = UpdateStorage::UnzipFile(appZipPath, appTempPath);
        DeleteFileW(appZipPath.c_str());
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = VerifyAppExeHash(appTempPath, appPackage);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        status = RunUpdater(appTempPath, appPackage.version);
        if (!status.ok)
        {
            result.status = status;
            return result;
        }

        result.status = OkStatus();
        result.exitFlag = true;
        return result;
    }
}
