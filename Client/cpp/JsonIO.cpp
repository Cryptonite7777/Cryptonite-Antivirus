#include "JsonIO.h"

#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>

#include "Path.h"
#include "StringConvert.h"

using json = nlohmann::ordered_json;

namespace
{
    static ReleaseInfo MapReleaseInfo(const json& root)
    {
        ReleaseInfo releaseInfo = {};
        releaseInfo.releaseId = root.at("release_id").get<std::string>();
        releaseInfo.channel = root.at("channel").get<std::string>();
        releaseInfo.metadataSignature = root.at("manifest_sig").get<std::string>();

        const json& packageArray = root.at("artifacts");
        for (size_t i = 0; i < packageArray.size(); ++i)
        {
            const json& item = packageArray[i];
            Package package = {};
            package.component = item.at("component").get<std::string>();
            package.version = item.at("version").get<std::string>();
            package.fileId = item.at("file_id").get<std::string>();
            package.sha256 = item.at("sha256").get<std::string>();
            package.size = item.at("size").get<unsigned long long>();
            package.minClientVersion = item.at("min_client_version").get<std::string>();

            if (item.contains("entry_sha256") && !item["entry_sha256"].is_null())
            {
                package.entrySha256 = item["entry_sha256"].get<std::string>();
            }

            releaseInfo.packages.push_back(package);
        }

        return releaseInfo;
    }

    static SettingData MapSettingData(const json& jsonValue)
    {
        SettingData settingData = CreateDefaultSettingData();
        settingData.schemaVersion = jsonValue.value("schema_version", 1);
        settingData.appVersion = jsonValue.value("app_version", settingData.appVersion);
        settingData.rulesVersion = jsonValue.value("rules_version", settingData.rulesVersion);
        settingData.skippedAppVersion = jsonValue.value("skipped_app_version", "");
        settingData.isInitialized = jsonValue.value("is_initialized", settingData.isInitialized);
        return settingData;
    }

    static std::string LevelText(ResultLevel level)
    {
        switch (level)
        {
        case ResultLevel::Clean: return "clean";
        case ResultLevel::Suspicious: return "suspicious";
        case ResultLevel::Detected: return "detected";
        default: return "unknown";
        }
    }

    static std::string FileTypeText(FileType type)
    {
        switch (type)
        {
        case FileType::None: return "none";
        case FileType::PE: return "pe";
        case FileType::DOC: return "doc";
        case FileType::WEB: return "web";
        case FileType::SCRIPT: return "script";
        default: return "unknown";
        }
    }

    static std::string TimeText(uint64_t durationMs)
    {
        const uint64_t totalSeconds = durationMs / 1000;
        const uint64_t hours = totalSeconds / 3600;
        const uint64_t minutes = (totalSeconds % 3600) / 60;
        const uint64_t seconds = totalSeconds % 60;

        char buffer[32] = {};
        sprintf_s(buffer, "%02llu:%02llu:%02llu", hours, minutes, seconds);
        return buffer;
    }

    static json MakeRuleJson(const RuleHit& hit)
    {
        json tagArray = json::array();
        for (const auto& tag : hit.tags)
        {
            tagArray.push_back(WStringToUtf8(tag));
        }

        return {
            { "name", WStringToUtf8(hit.ruleName) },
            { "category", WStringToUtf8(hit.category) },
            { "tags", std::move(tagArray) }
        };
    }

    static json MakeFileJson(const ScanFile& file)
    {
        json ruleArray = json::array();
        for (const auto& hit : file.hits)
        {
            ruleArray.push_back(MakeRuleJson(hit));
        }

        return {
            { "path", WStringToUtf8(file.info.path) },
            { "extension", WStringToUtf8(file.info.extension) },
            { "type", FileTypeText(file.info.type) },
            { "platform", WStringToUtf8(file.info.platform) },
            { "size", file.info.size },
            { "result_level", LevelText(file.level) },
            { "score", file.score },
            { "name", WStringToUtf8(file.malwareName) },
            { "rules", std::move(ruleArray) }
        };
    }
}

ParseReleaseResult ParseReleaseInfo(const std::string& jsonText)
{
    ReleaseInfo releaseInfo = {};

    try
    {
        json root = json::parse(jsonText);

        if (!root.contains("release_id") || !root.contains("channel") || !root.contains("artifacts") || !root.contains("manifest_sig"))
        {
            return { ErrorStatus(ErrorCode::ManifestInvalid, "metadata fields missing"), releaseInfo };
        }

        if (!root.at("artifacts").is_array())
        {
            return { ErrorStatus(ErrorCode::ManifestInvalid, "artifacts must be an array"), releaseInfo };
        }

        return { OkStatus(), MapReleaseInfo(root) };
    }
    catch (...)
    {
        return { ErrorStatus(ErrorCode::JsonParseFailed, "metadata parse failed"), releaseInfo };
    }
}

SettingDataResult LoadSettingData(const std::wstring& jsonPath)
{
    HANDLE fileHandle = CreateFileW(
        jsonPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        SettingData settingData = CreateDefaultSettingData();
        Status saveStatus = SaveSettingData(settingData);
        if (!saveStatus.ok)
        {
            return { saveStatus, settingData };
        }

        return { OkStatus(), settingData };
    }

    LARGE_INTEGER fileSize = {};
    if (!GetFileSizeEx(fileHandle, &fileSize) || fileSize.QuadPart <= 0)
    {
        CloseHandle(fileHandle);
        SettingData settingData = CreateDefaultSettingData();
        SaveSettingData(settingData);
        return { OkStatus(), settingData };
    }

    std::string buffer(static_cast<size_t>(fileSize.QuadPart), 0);
    DWORD bytesRead = 0;
    BOOL readOk = ReadFile(
        fileHandle,
        &buffer[0],
        static_cast<DWORD>(buffer.size()),
        &bytesRead,
        NULL);
    CloseHandle(fileHandle);

    if (!readOk)
    {
        return { ErrorStatus(ErrorCode::SettingLoadFailed, "setting read failed"), CreateDefaultSettingData() };
    }

    try
    {
        json jsonValue = json::parse(buffer);
        return { OkStatus(), MapSettingData(jsonValue) };
    }
    catch (...)
    {
        SettingData settingData = CreateDefaultSettingData();
        SaveSettingData(settingData);
        return { OkStatus(), settingData };
    }
}

Status SaveSettingData(const SettingData& settingData)
{
    return SaveSettingData(settingData, GetAppPaths().settingJsonPath);
}

Status SaveSettingData(const SettingData& settingData, const std::wstring& jsonPath)
{
    json jsonValue;
    jsonValue["schema_version"] = settingData.schemaVersion;
    jsonValue["app_version"] = settingData.appVersion;
    jsonValue["rules_version"] = settingData.rulesVersion;
    jsonValue["skipped_app_version"] = settingData.skippedAppVersion;
    jsonValue["is_initialized"] = settingData.isInitialized;

    HANDLE fileHandle = CreateFileW(
        jsonPath.c_str(),
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        return ErrorStatus(ErrorCode::SettingSaveFailed, "setting open failed");
    }

    const std::string text = jsonValue.dump(2);
    DWORD bytesWritten = 0;
    BOOL writeOk = WriteFile(
        fileHandle,
        text.data(),
        static_cast<DWORD>(text.size()),
        &bytesWritten,
        NULL);

    CloseHandle(fileHandle);

    if (!writeOk || bytesWritten != text.size())
    {
        return ErrorStatus(ErrorCode::SettingSaveFailed, "setting write failed");
    }

    return OkStatus();
}

bool WriteScanReport(const ScanResult& result, const std::wstring& reportPath)
{
    namespace fs = std::filesystem;

    const fs::path path(reportPath);
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);

    std::ofstream output(path, std::ios::trunc);
    if (!output.is_open()) { return false; }

    json fileArray = json::array();
    for (const auto& file : result.files)
    {
        fileArray.push_back(MakeFileJson(file));
    }

    json root;
    root["summary"] = {
        { "scanned", result.count.scanned },
        { "detected", result.count.detected },
        { "suspicious", result.count.suspicious },
        { "time", TimeText(result.time.durationMs) }
    };
    root["file_info"] = std::move(fileArray);
    root["cache"] = {
        { "detect_pe", result.cache.detectPe },
        { "detect_doc", result.cache.detectDoc },
        { "detect_web", result.cache.detectWeb },
        { "detect_script", result.cache.detectScript },
        { "sus_action", result.cache.susAction },
        { "sus_format", result.cache.susFormat }
    };

    output << root.dump(2);
    return true;
}



