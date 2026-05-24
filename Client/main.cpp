#include <Windows.h>
#include <conio.h>

#include <cctype>
#include <string>

#include "ConsoleUi.h"
#include "JsonIO.h"
#include "Path.h"
#include "ReleaseMetadata.h"
#include "ScanService.h"
#include "SecurityUtils.h"
#include "SettingData.h"
#include "UpdateApply.h"
#include "UpdateChecker.h"
#include "WinHttpClient.h"

namespace
{
    struct InitResult
    {
        bool ok = false;
        bool exitFlag = false;
    };

    static ScanMode ReadScanMode(bool& exitFlag)
    {
        exitFlag = false;

        const int input = _getch();
        if (input == '0')
        {
            exitFlag = true;
            return ScanMode::None;
        }

        if (input == '1')
        {
            return ScanMode::Quick;
        }

        if (input == '2')
        {
            return ScanMode::Basic;
        }

        if (input == '3')
        {
            return ScanMode::Full;
        }

        return ScanMode::None;
    }

    static bool DeleteDetectedFile(const std::wstring& path)
    {
        if (path.empty())
        {
            return false;
        }

        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);

        if (DeleteFileW(path.c_str()))
        {
            return true;
        }

        if (MoveFileExW(path.c_str(), NULL, MOVEFILE_DELAY_UNTIL_REBOOT))
        {
            return true;
        }

        return false;
    }

    static void ShowResultPages(ViewResult view)
    {
        const int total = static_cast<int>(view.items.size());
        if (total <= 0)
        {
            ShowSummaryPage(view);
            _getch();
            return;
        }

        int index = 0;
        while (index < total)
        {
            ShowResultPage(view, index);

            const int key = std::tolower(_getch());

            if (key == 'y')
            {
                if (DeleteDetectedFile(view.items[index].path))
                {
                    view.cleaned++;
                }

                index++;
                continue;
            }

            if (key == 'n')
            {
                index++;
                continue;
            }

            if (key == 'q')
            {
                break;
            }
        }

        ShowSummaryPage(view);
        _getch();
    }

    static void RunMenuLoop()
    {
        while (true)
        {
            bool exitFlag = false;
            ScanMode mode = ReadScanMode(exitFlag);
            if (exitFlag)
            {
                break;
            }

            if (mode == ScanMode::None)
            {
                continue;
            }

            const ScanRunResult scanResult = RunScan(mode, ShowScanPage);
            if (!scanResult.status.ok)
            {
                ShowScanErrorPage(scanResult.status, scanResult.view);
                _getch();
                ShowMenuPage();
                continue;
            }

            ShowResultPages(scanResult.view);
            ShowMenuPage();
        }
    }

    static bool LoadReleaseInfo(WinHttpClient& httpClient, ReleaseInfo& releaseInfo)
    {
        std::string metadataJson;
        Status metadataStatus = httpClient.GetMetadataJson(metadataJson);
        ShowStartupStep(UiStep::FetchMetadata, "metadata", metadataStatus);
        if (!metadataStatus.ok)
        {
            return false;
        }

        ParseReleaseResult releaseResult = ParseReleaseInfo(metadataJson);
        ShowStartupStep(UiStep::ParseReleaseInfo, "releaseinfo", releaseResult.status);
        if (!releaseResult.status.ok)
        {
            return false;
        }

        Status verifyStatus = VerifyReleaseInfoSig(releaseResult.releaseInfo);
        ShowStartupStep(UiStep::VerifyReleaseSignature, "signature", verifyStatus);
        if (!verifyStatus.ok)
        {
            return false;
        }

        releaseInfo = releaseResult.releaseInfo;
        return true;
    }

    static InitResult RunFirstSetup(SettingData& settingData)
    {
        InitResult initResult = {};

        WinHttpClient httpClient;
        ReleaseInfo releaseInfo = {};
        if (!LoadReleaseInfo(httpClient, releaseInfo))
        {
            return initResult;
        }

        UpdateResult updateResult = UpdateChecker::Run(httpClient, releaseInfo, settingData);
        ShowStartupStep(UiStep::CheckUpdates, "update", updateResult.status);
        if (!updateResult.status.ok)
        {
            return initResult;
        }

        if (updateResult.exitFlag)
        {
            initResult.ok = true;
            initResult.exitFlag = true;

            return initResult;
        }

        if (!UpdateChecker::CanScan())
        {
            ShowStartupStep(UiStep::CheckUpdates, "update", ErrorStatus(ErrorCode::RulesMissing, "rules or cache not ready"));
            return initResult;
        }

        settingData.isInitialized = 1;
        settingData.skippedAppVersion.clear();

        Status saveStatus = SaveSettingData(settingData);
        if (!saveStatus.ok)
        {
            ShowStartupStep(UiStep::CheckUpdates, "setting", saveStatus);
            return initResult;
        }

        initResult.ok = true;
        return initResult;
    }

    static InitResult RunUpdateCheck(SettingData& settingData)
    {
        InitResult initResult = {};

        WinHttpClient httpClient;
        ReleaseInfo releaseInfo = {};
        if (!LoadReleaseInfo(httpClient, releaseInfo))
        {
            initResult.ok = UpdateChecker::CanScan();
            return initResult;
        }

        UpdateResult updateResult = UpdateChecker::Run(httpClient, releaseInfo, settingData);
        ShowStartupStep(UiStep::CheckUpdates, "update", updateResult.status);
        if (!updateResult.status.ok)
        {

            return initResult;
        }

        if (updateResult.exitFlag)
        {
            initResult.ok = true;
            initResult.exitFlag = true;
            return initResult;
        }

        initResult.ok = UpdateChecker::CanScan();
        return initResult;
    }
}

int wmain(int argc, wchar_t* argv[])
{
    if (!InitConsoleUi())
    {
        return -1;
    }

    const bool updateMode = UpdateApply::IsUpdateMode(argc, argv);
    if (updateMode)
    {
        Status applyStatus = UpdateApply::Execute(argc, argv);
        ShowStartupStep(UiStep::ApplyUpdate, "updater", applyStatus);
        if (!applyStatus.ok)
        {
            _getch();
            return -1;
        }

        return 0;
    }

    Status pathStatus = InitPaths();
    ShowStartupStep(UiStep::InitPaths, "path", pathStatus);
    if (!pathStatus.ok)
    {
        _getch();
        return -1;
    }

    std::wstring jsonPath = GetAppPaths().settingJsonPath;
    SettingDataResult loadSettingResult = LoadSettingData(jsonPath);
    ShowStartupStep(UiStep::LoadSettings, "setting", loadSettingResult.status);
    if (!loadSettingResult.status.ok)
    {
        _getch();
        return -1;
    }

    SettingData settingData = loadSettingResult.settingData;
    const bool isFirstRun = (settingData.isInitialized == 0);
    const InitResult initResult = isFirstRun ? RunFirstSetup(settingData) : RunUpdateCheck(settingData);

    if (!initResult.ok)
    {
        _getch();
        ShutdownScan();
        return -1;
    }

    if (initResult.exitFlag)
    {
        ShutdownScan();
        return 0;
    }

    ShowMenuPage();
    RunMenuLoop();
    ShutdownScan();
    return 0;
}
