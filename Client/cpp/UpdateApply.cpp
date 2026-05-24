#include <Windows.h>
#include <shellapi.h>

#include "ConfigData.h"
#include "Path.h"
#include "SecurityUtils.h"
#include "UpdateApply.h"
#include "UpdateStorage.h"
#include "SettingData.h"
#include "JsonIO.h"
#include "StringConvert.h"

#pragma comment(lib, "Shell32.lib")

/*
 argv[0] = Updater.exe 경로
 argv[1] = update arg
 argv[2] = staging app Temp 경로
 argv[3] = Program Files 설치 경로
 argv[4] = setting.json 경로
 argv[5] = 새 app 버전
 argv[6] = 기존 AntiVirus.exe PID
*/
namespace
{
    static std::wstring GetParentDir(const std::wstring& path)
    {
        const size_t pos = path.find_last_of(L"\\/");
        if (pos == std::wstring::npos)
        {
            return L"";
        }

        return path.substr(0, pos);
    }

    static Status WaitForOldProcess(DWORD processId)
    {
        HANDLE processHandle = OpenProcess(SYNCHRONIZE, FALSE, processId);
        if (!processHandle)
        {
            return OkStatus();
        }

        const DWORD waitResult = WaitForSingleObject(processHandle, 60000);
        CloseHandle(processHandle);

        if (waitResult == WAIT_OBJECT_0)
        {
            return OkStatus();
        }

        return ErrorStatus(ErrorCode::AppUpdateFailed, "old app process still running");
    }

}

namespace UpdateApply
{
    bool IsUpdateMode(int argc, wchar_t* argv[])
    {
        if (argc <= 1)
        {
            return false;
        }

        std::wstring updateArg;
        if (!LoadText(ConfigData::EncApp::kUpdateArg, sizeof(ConfigData::EncApp::kUpdateArg), updateArg))
        {
            return false;
        }

        const bool result = wcscmp(argv[1], updateArg.c_str()) == 0;
        ClearText(updateArg);
        return result;
    }

    Status Execute(int argc, wchar_t* argv[])
    {
        if (argc < 7)
        {
            return ErrorStatus(ErrorCode::InvalidArgument, "update arguments invalid");
        }

        std::wstring tempDir = argv[2];
        std::wstring installDir = argv[3];
        std::wstring jsonPath = argv[4];
        std::string newVersion = WStringToUtf8(argv[5]);
        DWORD oldProcessId = wcstoul(argv[6], NULL, 10);

        Status status = WaitForOldProcess(oldProcessId);
        if (!status.ok)
        {
            return status;
        }

        status = UpdateStorage::CopyDir(tempDir, installDir);
        if (!status.ok)
        {
            return status;
        }

        SettingDataResult load = LoadSettingData(jsonPath);
        if (!load.status.ok)
        {
            return load.status;
        }

        load.settingData.appVersion = newVersion;
        load.settingData.skippedAppVersion = "";

        status = SaveSettingData(load.settingData, jsonPath);
        if (!status.ok)
        {
            return status;
        }

        const std::wstring stagingAppDir = GetParentDir(tempDir);
        const std::wstring stagingDir = GetParentDir(stagingAppDir);
        if (!stagingDir.empty())
        {
            UpdateStorage::DeleteDir(stagingDir);
        }

        std::wstring appPath = installDir + L"\\" + ConfigData::Update::kAppExe;
        HINSTANCE launchResult = ShellExecuteW(
            NULL,
            L"open",
            appPath.c_str(),
            NULL,
            installDir.c_str(),
            SW_SHOWNORMAL);

        if ((INT_PTR)launchResult <= 32)
        {
            return ErrorStatus(ErrorCode::AppUpdateFailed, "updated app launch failed");
        }

        return OkStatus();
    }
}
