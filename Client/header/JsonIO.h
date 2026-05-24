#pragma once

#include <string>

#include "ReleaseMetadata.h"
#include "SettingData.h"
#include "ScanTypes.h"

ParseReleaseResult ParseReleaseInfo(const std::string& jsonText);
SettingDataResult LoadSettingData(const std::wstring& jsonPath);
Status SaveSettingData(const SettingData& settingData);
Status SaveSettingData(const SettingData& settingData, const std::wstring& jsonPath);
bool WriteScanReport(const ScanResult& result, const std::wstring& reportPath);

