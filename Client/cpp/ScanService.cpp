#include "ScanService.h"

#include <Windows.h>

#include <filesystem>
#include <string>
#include <vector>

#include "ConfigData.h"
#include "JsonIO.h"
#include "Path.h"
#include "RuleLoader.h"
#include "ScanWalker.h"

namespace
{
    namespace fs = std::filesystem;

    bool gEngineReady = false;
    bool gRulesReady = false;
    ScanRules gRules = {};

    static std::wstring MakeReportPath()
    {
        SYSTEMTIME now = {};
        GetLocalTime(&now);

        wchar_t fileName[MAX_PATH] = {};
        swprintf_s(fileName,
                   L"ScanResult%02u%02u_%02u%02u%02u.json",
                   now.wMonth,
                   now.wDay,
                   now.wHour,
                   now.wMinute,
                   now.wSecond);

        return (fs::path(GetAppPaths().reportsDir) / fileName).wstring();
    }

    static void ResetErrorLog()
    {
        const fs::path logPath = fs::path(GetAppPaths().reportsDir) / ConfigData::Yara::kErrorLogName;
        std::error_code ec;
        fs::create_directories(logPath.parent_path(), ec);

        HANDLE fileHandle = CreateFileW(
            logPath.c_str(),
            GENERIC_WRITE,
            0,
            NULL,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            NULL);

        if (fileHandle != INVALID_HANDLE_VALUE) { CloseHandle(fileHandle); }
    }

    static bool LoadRuleData(const wchar_t* ruleDir, const wchar_t* yaracName, RuleSet& ruleSet)
    {
        RuleLoadOption option = {};
        option.dir = GetRulePath(ruleDir);
        option.cachePath = GetCachePath(yaracName);
        option.forceCompile = false;
        return LoadRuleSet(option, ruleSet);
    }

    static void UnloadScanRules()
    {
        UnloadRuleSet(gRules.detectPe);
        UnloadRuleSet(gRules.detectDoc);
        UnloadRuleSet(gRules.detectWeb);
        UnloadRuleSet(gRules.detectScript);
        UnloadRuleSet(gRules.susAction);
        UnloadRuleSet(gRules.susFormat);
        gRulesReady = false;
    }

    static bool LoadScanRules()
    {
        if (gRulesReady)
        {
            return true;
        }

        if (!gEngineReady)
        {
            if (!InitRuleEngine())
            {
                return false;
            }

            gEngineReady = true;
        }

        if (!LoadRuleData(ConfigData::Yara::kDetectPeDir, ConfigData::Yara::kDetectPeYarac, gRules.detectPe))
        {
            UnloadScanRules();
            return false;
        }

        if (!LoadRuleData(ConfigData::Yara::kDetectDocDir, ConfigData::Yara::kDetectDocYarac, gRules.detectDoc))
        {
            UnloadScanRules();
            return false;
        }

        if (!LoadRuleData(ConfigData::Yara::kDetectWebDir, ConfigData::Yara::kDetectWebYarac, gRules.detectWeb))
        {
            UnloadScanRules();
            return false;
        }

        if (!LoadRuleData(ConfigData::Yara::kDetectScriptDir, ConfigData::Yara::kDetectScriptYarac, gRules.detectScript))
        {
            UnloadScanRules();
            return false;
        }

        if (!LoadRuleData(ConfigData::Yara::kSusActionDir, ConfigData::Yara::kSusActionYarac, gRules.susAction))
        {
            UnloadScanRules();
            return false;
        }

        if (!LoadRuleData(ConfigData::Yara::kSusFormatDir, ConfigData::Yara::kSusFormatYarac, gRules.susFormat))
        {
            UnloadScanRules();
            return false;
        }

        gRulesReady = true;
        return true;
    }

    static ScanTarget MakeScanTarget(ScanMode mode)
    {
        ScanTarget target = {};
        target.mode = mode;
        target.paths = BuildScanPaths(mode);
        return target;
    }

    static RuleCache MakeRuleCache()
    {
        RuleCache cache = {};
        cache.detectPe = gRules.detectPe.cache;
        cache.detectDoc = gRules.detectDoc.cache;
        cache.detectWeb = gRules.detectWeb.cache;
        cache.detectScript = gRules.detectScript.cache;
        cache.susAction = gRules.susAction.cache;
        cache.susFormat = gRules.susFormat.cache;
        return cache;
    }

    static ViewStatus MakeViewStatus(const ScanResult& scan, const std::wstring& phase, const std::wstring& currentPath)
    {

        ViewStatus view = {};
        view.mode = scan.mode;
        view.phase = phase;
        view.currentPath = currentPath;
        view.count = scan.count;
        view.startTick = scan.time.startTick;
        return view;
    }

    static void SendView(const ScanCallback& onProgress, const ViewStatus& view)
    {
        if (onProgress)
        {
            onProgress(view);
        }
    }

    static ViewResult MakeViewResult(const ScanResult& scan, const std::wstring& reportPath)
    {
        ViewResult view = {};
        view.mode = scan.mode;
        view.count = scan.count;
        view.durationMs = scan.time.durationMs;
        view.reportPath = reportPath;

        for (const auto& file : scan.files)
        {
            ViewItem item = {};
            item.level = file.level;
            item.score = file.score;
            item.name = file.malwareName;
            item.path = file.info.path;

            for (const auto& hit : file.hits)
            {
                item.rules.push_back(hit.ruleName);
            }
            
            view.items.push_back(item);
        }

        return view;
    }
}

ScanRunResult RunScan(ScanMode mode, const ScanCallback& onProgress)
{
    ScanRunResult run = {};
    run.status = OkStatus();

    ScanResult scan = {};
    scan.mode = mode;
    scan.time.startTick = GetTickCount64();
    SendView(onProgress, MakeViewStatus(scan, L"Loading rules", L""));

    if (!LoadScanRules())
    {
        run.status = ErrorStatus(ErrorCode::RulesMissing, "rules load failed");
        run.view = MakeViewResult(scan, L"");
        return run;
    }

    ScanTarget target = MakeScanTarget(mode);
    if (target.paths.empty())
    {
        run.status = ErrorStatus(ErrorCode::PathInitFailed, "scan path build failed");
        run.view = MakeViewResult(scan, L"");
        return run;
    }

    scan.cache = MakeRuleCache();
    ResetErrorLog();
    SendView(onProgress, MakeViewStatus(scan, L"Scanning", L""));

    if (!ScanPaths(gRules, target, scan, onProgress))
    {
        run.status = ErrorStatus(ErrorCode::FileReadFailed, "scan path read failed");
    }

    scan.time.durationMs = GetTickCount64() - scan.time.startTick;

    const std::wstring reportPath = MakeReportPath();
    if (!WriteScanReport(scan, reportPath) && run.status.ok)
    {
        run.status = ErrorStatus(ErrorCode::FileWriteFailed, "scan report save failed");
    }

    SendView(onProgress, MakeViewStatus(scan, L"Completed", L""));
    run.view = MakeViewResult(scan, reportPath);
    return run;
}

void ShutdownScan()
{
    UnloadScanRules();

    if (gEngineReady)
    {
        ShutdownRuleEngine();
        gEngineReady = false;
    }
}













