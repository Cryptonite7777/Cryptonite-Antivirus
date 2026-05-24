#pragma once

#include "ReleaseMetadata.h"
#include "UpdateResult.h"
#include "SettingData.h"

class WinHttpClient;

namespace UpdateChecker
{
    bool HasRules();
    bool HasCaches();
    bool CanScan();
    UpdateResult Run(WinHttpClient& httpClient, const ReleaseInfo& releaseInfo, SettingData& userData);
}



