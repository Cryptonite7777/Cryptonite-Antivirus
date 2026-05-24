#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

struct YR_RULES;

// 스캔모드, 상태
enum class ScanMode
{
    None,
    Quick,
    Basic,
    Full
};

enum class ResultLevel
{
    Clean,
    Suspicious,
    Detected
};

enum class FileType
{
    None,
    PE,
    DOC,
    WEB,
    SCRIPT
};

struct ScanCount
{
    size_t scanned = 0;
    size_t detected = 0;
    size_t suspicious = 0;
};

struct ScanTime
{
    uint64_t startTick = 0;
    uint64_t durationMs = 0;
};

// 룰, 캐시
struct RuleHit
{
    std::wstring ruleName;
    std::vector<std::wstring> tags;
    std::wstring category;
};

struct RuleCache
{
    bool detectPe = false;
    bool detectDoc = false;
    bool detectWeb = false;
    bool detectScript = false;
    bool susAction = false;
    bool susFormat = false;
};

struct RuleLoadOption
{
    std::wstring dir;
    std::wstring cachePath;
    bool forceCompile = false;
};

struct RuleSet
{
    YR_RULES* handle = nullptr;
    bool cache = false;
    std::vector<std::wstring> rulePaths;
};

struct ScanRules
{
    RuleSet detectPe;
    RuleSet detectDoc;
    RuleSet detectWeb;
    RuleSet detectScript;
    RuleSet susAction;
    RuleSet susFormat;
};

// 엔진 결과
struct ScanTarget
{
    ScanMode mode = ScanMode::None;
    std::vector<std::wstring> paths;
};

struct FileInfo
{
    std::wstring path;
    std::wstring extension;
    std::wstring platform;
    FileType type = FileType::None;
    bool mismatch = false;
    uint64_t size = 0;
};

struct ScanFile
{
    FileInfo info;
    std::vector<RuleHit> hits;
    ResultLevel level = ResultLevel::Clean;
    int score = 0;
    std::wstring malwareName;
};

struct ScanResult
{
    ScanMode mode = ScanMode::None;
    std::vector<ScanFile> files;
    ScanCount count;
    RuleCache cache;
    ScanTime time;
};

// UI
struct ViewStatus
{
    ScanMode mode = ScanMode::None;
    std::wstring phase;
    std::wstring currentPath;
    ScanCount count;
    uint64_t startTick = 0;
};

struct ViewItem
{
    ResultLevel level = ResultLevel::Clean;
    int score = 0;
    std::wstring name;
    std::wstring path;
    std::vector<std::wstring> rules;
};

struct ViewResult
{
    ScanMode mode = ScanMode::None;
    ScanCount count;
    size_t cleaned = 0;
    uint64_t durationMs = 0;
    std::vector<ViewItem> items;
    std::wstring reportPath;
};

using ScanCallback = std::function<void(const ViewStatus&)>;






