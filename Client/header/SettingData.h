#pragma once

#include <string>

#include "AppStatus.h"
#include "ConfigData.h"

struct SettingData
{
    int schemaVersion;
    std::string appVersion;
    std::string rulesVersion;
    std::string skippedAppVersion;
    int isInitialized;
};

struct SettingDataResult
{
    Status status;
    SettingData settingData;
};

inline SettingData CreateDefaultSettingData()
{
    SettingData settingData = {};
    settingData.schemaVersion = 1;
    settingData.appVersion = ConfigData::App::kCurrentAppVersion;
    settingData.rulesVersion = "";
    settingData.skippedAppVersion = "";
    settingData.isInitialized = 0;
    return settingData;
}

