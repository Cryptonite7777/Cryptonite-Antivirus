#pragma once

#include "AppStatus.h"
#include "ReleaseMetadata.h"
#include "SettingData.h"

class WinHttpClient;

namespace UpdateRulesService
{
    Status Run(WinHttpClient& httpClient, const Package& rulesPackage, SettingData& userData);
}



