#pragma once

#include "ReleaseMetadata.h"
#include "UpdateResult.h"
#include "SettingData.h"

class WinHttpClient;

namespace UpdateAppService
{
    UpdateResult Run(WinHttpClient& httpClient, const Package& appPackage, SettingData& userData);
}



