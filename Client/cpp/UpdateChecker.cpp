#include "UpdateChecker.h"

#include "ConfigData.h"
#include "UpdateAppService.h"
#include "UpdateRulesService.h"
#include "Path.h"
#include "UpdateStorage.h"


namespace UpdateChecker
{
    bool HasRules()
    {
        for (const auto* dir : ConfigData::Yara::kRuleDirs)
        {
            if (!UpdateStorage::HasYarFile(GetAppPaths().rulesDir + L"\\" + dir))
            {
                return false;
            }
        }

        return true;
    }

    bool HasCaches()
    {
        for (const auto* fileName : ConfigData::Yara::kCacheFiles)
        {
            if (!UpdateStorage::FileExists(GetAppPaths().cacheDir + L"\\" + fileName))
            {
                return false;
            }
        }

        return true;
    }

    bool CanScan()
    {
        return HasRules() || HasCaches();
    }

    UpdateResult Run(WinHttpClient& httpClient, const ReleaseInfo& releaseInfo, SettingData& userData)
    {
        UpdateResult updateResult = {};
        updateResult.status = OkStatus();
        updateResult.exitFlag = false;

        const Package* rulesPackage = FindArtifact(releaseInfo, "rules");
        if (rulesPackage)
        {
            Status rulesStatus = UpdateRulesService::Run(httpClient, *rulesPackage, userData);
            if (!rulesStatus.ok)
            {
                updateResult.status = rulesStatus;
                return updateResult;
            }
        }

        if (!CanScan())
        {
            updateResult.status = ErrorStatus(ErrorCode::RulesMissing, "rules or cache not ready");
            return updateResult;
        }

        const Package* appPackage = FindArtifact(releaseInfo, "app");
        if (appPackage)
        {
            UpdateResult appResult = UpdateAppService::Run(httpClient, *appPackage, userData);
            updateResult.status = appResult.status;
            updateResult.exitFlag = appResult.exitFlag;
        }

        return updateResult;
    }
}










