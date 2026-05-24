#pragma once

#include <Windows.h>
#include <winhttp.h>

namespace ConfigData
{
    namespace App
    {
        inline constexpr char kCurrentAppVersion[] = "1.0.0";
        inline constexpr INTERNET_PORT kServerPort = INTERNET_DEFAULT_HTTPS_PORT;
    }

    namespace EncApp
    {
        /*
            실제 데이터는 보안상 제거 했습니다.
            실제 사용 시 암호화된 byte array 형태로 교체해야 합니다.
        */
        inline constexpr unsigned char kServerHost[] = { 0x00 };
        inline constexpr unsigned char kUserAgent[] = { 0x00 };
        inline constexpr unsigned char kUpdateArg[] = { 0x00 };
        inline constexpr unsigned char kMetadataPath[] = { 0x00 };
        inline constexpr unsigned char kDownloadTokenPath[] = { 0x00 };
        inline constexpr unsigned char kDownloadOncePath[] = { 0x00 };
        inline constexpr unsigned char kDownloadSecret[] = { 0x00 };
        inline constexpr unsigned char kMetadataSecret[] = { 0x00 };
    }

    namespace Yara
    {
        inline constexpr wchar_t kDetectPeDir[] = L"Detection\\PE";
        inline constexpr wchar_t kDetectDocDir[] = L"Detection\\DOC";
        inline constexpr wchar_t kDetectWebDir[] = L"Detection\\WEB";
        inline constexpr wchar_t kDetectScriptDir[] = L"Detection\\SCRIPT";
        inline constexpr wchar_t kSusActionDir[] = L"Suspected\\ACTION";
        inline constexpr wchar_t kSusFormatDir[] = L"Suspected\\FORMAT";

        inline constexpr wchar_t kDetectPeYarac[] = L"detect_pe.bin";
        inline constexpr wchar_t kDetectDocYarac[] = L"detect_doc.bin";
        inline constexpr wchar_t kDetectWebYarac[] = L"detect_web.bin";
        inline constexpr wchar_t kDetectScriptYarac[] = L"detect_script.bin";
        inline constexpr wchar_t kSusActionYarac[] = L"sus_action.bin";
        inline constexpr wchar_t kSusFormatYarac[] = L"sus_format.bin";

        inline constexpr wchar_t kErrorLogName[] = L"error.log";

        inline constexpr int kDetectScore = 100;
        inline constexpr int kCriticalScore = 35;
        inline constexpr int kSuspiciousScore = 15;
        inline constexpr int kGenericScore = 5;
        inline constexpr int kMismatchScore = 15;

        inline constexpr const wchar_t* kRuleDirs[] =
        {
            kDetectPeDir,
            kDetectDocDir,
            kDetectWebDir,
            kDetectScriptDir,
            kSusActionDir,
            kSusFormatDir
        };

        inline constexpr const wchar_t* kCacheFiles[] =
        {
            kDetectPeYarac,
            kDetectDocYarac,
            kDetectWebYarac,
            kDetectScriptYarac,
            kSusActionYarac,
            kSusFormatYarac
        };
    }

    namespace Path
    {
        inline constexpr wchar_t kProduct[] = L"CryptoniteAV";
        inline constexpr wchar_t kConfigDir[] = L"config";
        inline constexpr wchar_t kRulesDir[] = L"rules";
        inline constexpr wchar_t kCacheDir[] = L"cache";
        inline constexpr wchar_t kReportsDir[] = L"reports";
        inline constexpr wchar_t kSettingFile[] = L"setting.json";
        inline constexpr wchar_t kStagingDir[] = L"staging";
        inline constexpr wchar_t kStagingRulesDir[] = L"staging\\rules";
        inline constexpr wchar_t kStagingAppDir[] = L"staging\\app";
    }

    namespace Update
    {
        inline constexpr wchar_t kRulesZip[] = L"rules.zip";
        inline constexpr wchar_t kAppZip[] = L"app.zip";
        inline constexpr wchar_t kAppExe[] = L"AntiVirus.exe";
        inline constexpr wchar_t kTempDir[] = L"Temp";
    }

    namespace Scan
    {
        inline constexpr const wchar_t* kPeExts[] =
        {
            L".exe", L".dll", L".sys", L".ocx", L".scr", L".cpl", L".drv", L".efi"
        };

        inline constexpr const wchar_t* kDocExts[] =
        {
            L".doc", L".xls", L".ppt", L".hwp", L".docx", L".xlsx", L".pptx", L".pdf", L".rtf"
        };

        inline constexpr const wchar_t* kWebExts[] =
        {
            L".html", L".htm", L".php", L".asp", L".aspx", L".jsp", L".css"
        };

        inline constexpr const wchar_t* kScriptExts[] =
        {
            L".bat", L".cmd", L".ps1", L".vbs", L".js", L".py", L".sh"
        };

        inline constexpr const wchar_t* kArchiveExts[] =
        {
            L".zip", L".rar", L".7z", L".jar", L".apk"
        };
    }

    namespace Ui
    {
        inline constexpr const wchar_t* kLogo[] =
        {
            L"-------------------------------------------------------------",
            L"|     ___          __  _ _    ___                    ___ ____  |",
            L"|    /   |  ____  / /_(_) |  / (_)______  _______   <  // __ \\ |",
            L"|   / /| | / __ \\/ __/ /| | / / / ___/ / / / ___/   / // / / / |",
            L"|  / ___ |/ / / / /_/ / | |/ / / /  / /_/ (__  )   / // /_/ /  |",
            L"| /_/  |_/_/ /_/\\__/_/  |___/_/_/   \\____/____/   /_(_)____/   |",
            L"|                                                              |",
            L"|                          AntiVirus 1.0                       |",
            L"-------------------------------------------------------------"
        };

        inline constexpr int kLabelX = 4;
        inline constexpr int kValueX = 18;
        inline constexpr int kSummaryX = -1;
        inline constexpr int kDotsWidth = 3;
        inline constexpr int kReportMargin = 24;

        inline constexpr const wchar_t* kStepTexts[] =
        {
            L"Applying app update",
            L"Initializing local environment",
            L"Loading settings",
            L"Fetching release metadata",
            L"Parsing release info",
            L"Verifying release signature",
            L"Checking updates"
        };

        inline constexpr const wchar_t* kModeTexts[] =
        {
            L"Quick Scan",
            L"Basic Scan",
            L"Full Scan"
        };
    }
}






