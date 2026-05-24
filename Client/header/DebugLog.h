#pragma once

#ifdef SetDebugMode

#include <string>

namespace DebugTitle
{
    inline constexpr wchar_t Main[] = L"MAIN";
    inline constexpr wchar_t Path[] = L"PATH";
    inline constexpr wchar_t Setting[] = L"SETTING";
    inline constexpr wchar_t BootstrapStart[] = L"BOOTSTRAP_START";
    inline constexpr wchar_t BootstrapEnd[] = L"BOOTSTRAP_END";
    inline constexpr wchar_t RuleLoad[] = L"RULE_LOAD";
}

namespace DebugKey
{
    inline constexpr wchar_t InitConsoleUi[] = L"InitConsoleUi";
    inline constexpr wchar_t UpdateMode[] = L"UpdateMode";
    inline constexpr wchar_t BuildMode[] = L"BuildMode";

    inline constexpr wchar_t InitPaths[] = L"InitPaths";
    inline constexpr wchar_t ProgramFilesDir[] = L"ProgramFilesDir";
    inline constexpr wchar_t ProgramDataDir[] = L"ProgramDataDir";
    inline constexpr wchar_t ConfigDir[] = L"ConfigDir";
    inline constexpr wchar_t RulesDir[] = L"RulesDir";
    inline constexpr wchar_t CacheDir[] = L"CacheDir";
    inline constexpr wchar_t ReportsDir[] = L"ReportsDir";
    inline constexpr wchar_t SettingJsonPath[] = L"SettingJsonPath";
    inline constexpr wchar_t StagingRulesDir[] = L"StagingRulesDir";
    inline constexpr wchar_t StagingAppDir[] = L"StagingAppDir";
    inline constexpr wchar_t System32Dir[] = L"System32Dir";
    inline constexpr wchar_t SysWow64Dir[] = L"SysWow64Dir";

    inline constexpr wchar_t LoadSetting[] = L"LoadSetting";
    inline constexpr wchar_t SchemaVersion[] = L"SchemaVersion";
    inline constexpr wchar_t LocalAppVersion[] = L"LocalAppVersion";
    inline constexpr wchar_t LocalRulesVersion[] = L"LocalRulesVersion";
    inline constexpr wchar_t SkippedAppVersion[] = L"SkippedAppVersion";
    inline constexpr wchar_t IsInitialized[] = L"IsInitialized";

    inline constexpr wchar_t RunMode[] = L"RunMode";
    inline constexpr wchar_t RequireServer[] = L"RequireServer";

    inline constexpr wchar_t LoadReleaseInfo[] = L"LoadReleaseInfo";
    inline constexpr wchar_t ReleaseId[] = L"ReleaseId";
    inline constexpr wchar_t Channel[] = L"Channel";
    inline constexpr wchar_t PackageCount[] = L"PackageCount";
    inline constexpr wchar_t ServerAppVersion[] = L"ServerAppVersion";
    inline constexpr wchar_t ServerRulesVersion[] = L"ServerRulesVersion";
    inline constexpr wchar_t Reason[] = L"Reason";

    inline constexpr wchar_t ExitFlag[] = L"ExitFlag";

    inline constexpr wchar_t LoadRules[] = L"LoadRules";
    inline constexpr wchar_t DetectPe[] = L"DetectPe";
    inline constexpr wchar_t DetectDoc[] = L"DetectDoc";
    inline constexpr wchar_t DetectWeb[] = L"DetectWeb";
    inline constexpr wchar_t DetectScript[] = L"DetectScript";
    inline constexpr wchar_t SusAction[] = L"SusAction";
    inline constexpr wchar_t SusFormat[] = L"SusFormat";
    inline constexpr wchar_t RuleEngine[] = L"RuleEngine";
}

struct DevItem
{
    const wchar_t* key;
    std::wstring value;
};

void InitDevLog();
void DevLogBlock(const wchar_t* title, const DevItem* items, int count);

std::wstring DevText(bool value);
std::wstring DevText(int value);
std::wstring DevText(const char* value);
std::wstring DevText(const wchar_t* value);
std::wstring DevText(const std::string& value);
std::wstring DevText(const std::wstring& value);

#endif
