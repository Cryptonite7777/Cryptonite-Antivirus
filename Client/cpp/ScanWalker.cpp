#include "ScanWalker.h"

#include <Windows.h>
#include <array>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "ConfigData.h"
#include "Path.h"
#include "SecurityUtils.h"
#include "YaraScanner.h"

namespace
{
    namespace fs = std::filesystem;

    struct FileMagic
    {
        bool isMz = false;
        bool isPdf = false;
        bool isZip = false;
        bool isRtf = false;
        bool isOle = false;
    };

    struct RouteInfo
    {
        FileType type = FileType::None;
        bool mismatch = false;
    };

    static int GetMaxDepth(ScanMode mode)
    {
        switch (mode)
        {
        case ScanMode::Quick: return 2;
        case ScanMode::Basic: return 4;
        case ScanMode::Full: return -1;
        default: return -1;
        }
    }

    static std::wstring ToLower(const std::wstring& text)
    {
        std::wstring value = text;
        for (auto& ch : value)
        {
            ch = static_cast<wchar_t>(towlower(ch));
        }

        return value;
    }

    static bool HasExt(const std::wstring& ext, const wchar_t* const list[], size_t count)
    {
        for (size_t i = 0; i < count; ++i)
        {
            if (ext == list[i]) { return true; }
        }

        return false;
    }

    static FileType GetExtType(const std::wstring& ext)
    {
        if (HasExt(ext, ConfigData::Scan::kPeExts, _countof(ConfigData::Scan::kPeExts)))
        {
            return FileType::PE;
        }

        if (HasExt(ext, ConfigData::Scan::kDocExts, _countof(ConfigData::Scan::kDocExts)))
        {
            return FileType::DOC;
        }

        if (HasExt(ext, ConfigData::Scan::kWebExts, _countof(ConfigData::Scan::kWebExts)))
        {
            return FileType::WEB;
        }

        if (HasExt(ext, ConfigData::Scan::kScriptExts, _countof(ConfigData::Scan::kScriptExts)))
        {
            return FileType::SCRIPT;
        }

        return FileType::None;
    }

    static bool IsArchiveExt(const std::wstring& ext)
    {
        return HasExt(ext, ConfigData::Scan::kArchiveExts, _countof(ConfigData::Scan::kArchiveExts));
    }

    static bool HasPrefix(const std::array<unsigned char, 8>& data, const unsigned char* prefix, size_t size)
    {
        if (data.size() < size) { return false; }

        for (size_t i = 0; i < size; i++)
        {
            if (data[i] != prefix[i]) { return false; }
        }

        return true;
    }

    static void ReadMagic(const fs::path& path, FileMagic& magic)
    {
        magic = {};

        std::ifstream input(path, std::ios::binary);
        if (!input.is_open()) { return ; }

        std::array<unsigned char, 8> buf{};
        input.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));

        static const unsigned char kMz[] = { 0x4D, 0x5A };
        static const unsigned char kPdf[] = { 0x25, 0x50, 0x44, 0x46 };
        static const unsigned char kZip[] = { 0x50, 0x4B };
        static const unsigned char kRtf[] = { 0x7B, 0x5C, 0x72, 0x74, 0x66 };
        static const unsigned char kOle[] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };

        magic.isMz = HasPrefix(buf, kMz, sizeof(kMz));
        magic.isPdf = HasPrefix(buf, kPdf, sizeof(kPdf));
        magic.isZip = HasPrefix(buf, kZip, sizeof(kZip));
        magic.isRtf = HasPrefix(buf, kRtf, sizeof(kRtf));
        magic.isOle = HasPrefix(buf, kOle, sizeof(kOle));
    }

    static FileType GetMagicType(const std::wstring& ext, const FileMagic& magic)
    {
        if (magic.isMz) { return FileType::PE; }
        if (magic.isPdf || magic.isRtf || magic.isOle) { return FileType::DOC; }
        if (magic.isZip) { return IsArchiveExt(ext) ? FileType::None : FileType::DOC; }

        return FileType::None;
    }

    static RouteInfo MakeRoute(FileType extType, FileType magicType)
    {
        RouteInfo route = {};
        route.type = (magicType != FileType::None) ? magicType : extType;

        if (magicType != FileType::None && extType != magicType)
        {
            route.mismatch = true;
        }

        if ((extType == FileType::PE || extType == FileType::DOC) && magicType == FileType::None)
        {
            route.mismatch = true;
        }

        return route;
    }


    static std::wstring MakePlatform(FileType type)
    {
        switch (type)
        {
        case FileType::PE: return L"W32";
        case FileType::DOC: return L"DOC";
        case FileType::WEB: return L"WEB";
        case FileType::SCRIPT: return L"SCRIPT";
        default: return L"Unknown";
        }
    }

    static bool IsReparse(const std::wstring& path)
    {
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES)
        {
            return false;
        }

        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    static bool ReadFileInfo(const std::wstring& pathText, FileInfo& info)
    {
        const fs::path path(pathText);
        std::error_code ec;
        info = {};
        info.path = pathText;
        info.extension = ToLower(path.has_extension() ? path.extension().wstring() : L"");

        FileMagic magic;
        ReadMagic(path, magic);

        const FileType extType = GetExtType(info.extension);
        const FileType magicType = GetMagicType(info.extension, magic);
        const RouteInfo route = MakeRoute(extType, magicType);
        if (route.type == FileType::None) { return false; }

        info.size = fs::file_size(path, ec);
        if (ec) { return false; }

        info.type = route.type;
        info.mismatch = route.mismatch;
        info.platform = MakePlatform(route.type);
        return true;
    }

    static const RuleSet* GetDetectRules(const ScanRules& rules, FileType type)
    {
        switch (type)
        {
        case FileType::PE: return &rules.detectPe;
        case FileType::DOC: return &rules.detectDoc;
        case FileType::WEB: return &rules.detectWeb;
        case FileType::SCRIPT: return &rules.detectScript;
        default: return nullptr;
        }
    }

    static const wchar_t* GetDetectStage(FileType type)
    {
        switch (type)
        {
        case FileType::PE: return L"detect_pe";
        case FileType::DOC: return L"detect_doc";
        case FileType::WEB: return L"detect_web";
        case FileType::SCRIPT: return L"detect_script";
        default: return L"detect";
        }
    }

    static std::wstring MakeDetectName(const ScanFile& file)
    {

        const RuleHit& firstHit = file.hits.front();
        return L"Detection/" + file.info.platform + L"." + firstHit.ruleName + L"." + std::to_wstring(file.info.size);
    }

    static std::wstring MakeSuspectName(const ScanFile& file)
    {
        return L"Suspicious/" + file.info.platform + L".Behavior." + std::to_wstring(file.info.size);
    }

    static bool IsSystemPath(const std::wstring& path)
    {
        const std::wstring lower = ToLower(path);
        const std::wstring system32 = ToLower(GetAppPaths().system32Dir + L"\\");
        const std::wstring sysWow64 = ToLower(GetAppPaths().sysWow64Dir + L"\\");

        return lower.compare(0, system32.size(), system32) == 0 || lower.compare(0, sysWow64.size(), sysWow64) == 0;
    }

    static bool CanSkipFile(const FileInfo& info)
    {
        if (info.type != FileType::PE || info.mismatch || !IsSystemPath(info.path) || !HasValidSign(info.path))
        {
            return false;
        }

        return true;
    }

    // Suspected는 각 태그에 critical, suspicious, generic 태그 별도로 붙여둠
    static bool HasScoreTag(const RuleHit& hit, const wchar_t* tag)
    {
        for (const auto& item : hit.tags)
        {
            if (_wcsicmp(item.c_str(), tag) == 0)
            {
                return true;
            }
        }

        return false;
    }

    static int CalcHitScore(const std::vector<RuleHit>& hits)
    {
        int score = 0;
        
        for (const auto& hit : hits)
        {
            const bool critical = HasScoreTag(hit, L"score_critical");
            const bool suspicious = HasScoreTag(hit, L"score_suspicious");
            const bool generic = HasScoreTag(hit, L"score_generic");

            if (critical)
            {
                score += ConfigData::Yara::kCriticalScore;
            }
            else if (suspicious)
            {
                score += ConfigData::Yara::kSuspiciousScore;
            }
            else if (generic || (!critical && !suspicious))
            {
                score += ConfigData::Yara::kGenericScore;
            }
        }

        return score;
    }

    static int CalcScore(const std::vector<RuleHit>& actionHits, const std::vector<RuleHit>& formatHits, bool mismatch)
    {
        int score = CalcHitScore(actionHits) + CalcHitScore(formatHits);
        if (mismatch)
        {
            score += ConfigData::Yara::kMismatchScore;
        }

        return score;
    }

    static void AddError(const std::wstring& path, const wchar_t* stage, int yaraCode)
    {
        const fs::path logPath = fs::path(GetAppPaths().reportsDir) / ConfigData::Yara::kErrorLogName;
        std::error_code ec;
        fs::create_directories(logPath.parent_path(), ec);

        std::wofstream output(logPath, std::ios::app);
        if (!output.is_open())
        {
            return;
        }

        output << L"[" << (stage ? stage : L"scan") << L"] code=" << yaraCode << L" path=" << path << L"\n";
    }

    static void SendProgress(const ScanResult& result, const std::wstring& currentPath, const ScanCallback& onProgress)
    {
        if (!onProgress)
        {
            return;
        }

        ViewStatus view = {};
        view.mode = result.mode;
        view.phase = L"Scanning";
        view.currentPath = currentPath;
        view.count = result.count;
        view.startTick = result.time.startTick;

        onProgress(view);
    }

    static bool RunDetection(const ScanRules& rules, ScanMode mode, ScanFile& file)
    {
        const RuleSet* ruleSet = GetDetectRules(rules, file.info.type);

        // mismatch일 경우 Sus 검사로 진행 
        if (!ruleSet || !ruleSet->handle || file.info.mismatch)
        {
            return false;
        }

        std::vector<RuleHit> hits;
        int yaraCode = ERROR_SUCCESS;
        if (!MatchRules(*ruleSet, mode, file.info.path, hits, yaraCode))
        {
            AddError(file.info.path, GetDetectStage(file.info.type), yaraCode);
            return false;
        }

        if (hits.empty())
        {
            return false;
        }

        file.hits = std::move(hits);
        file.level = ResultLevel::Detected;
        file.malwareName = MakeDetectName(file);
        return true;
    }

    static bool RunSuspected(const ScanRules& rules, ScanMode mode, ScanFile& file)
    {
        std::vector<RuleHit> actionHits;
        std::vector<RuleHit> formatHits;
        int yaraCode = ERROR_SUCCESS;

        if (rules.susAction.handle && !MatchRules(rules.susAction, mode, file.info.path, actionHits, yaraCode))
        {
            AddError(file.info.path, L"sus_action", yaraCode);
            return false;
        }

        if (rules.susFormat.handle && !MatchRules(rules.susFormat, mode, file.info.path, formatHits, yaraCode))
        {
            AddError(file.info.path, L"sus_format", yaraCode);
            return false;
        }

        file.score = CalcScore(actionHits, formatHits, file.info.mismatch);
        if (file.score < ConfigData::Yara::kDetectScore)
        {
            return false;
        }
        file.hits.insert(file.hits.end(), actionHits.begin(), actionHits.end());
        file.hits.insert(file.hits.end(), formatHits.begin(), formatHits.end());

        file.level = ResultLevel::Suspicious;
        file.malwareName = MakeSuspectName(file);
        return true;
    }

    static void ScanOneFile(const ScanRules& rules, const std::wstring& path, ScanResult& result, const ScanCallback& onProgress)
    {
        FileInfo info = {};
        if (!ReadFileInfo(path, info))
        {
            return;
        }

        result.count.scanned++;

        if (CanSkipFile(info))
        {
            SendProgress(result, path, onProgress);
            return;
        }

        ScanFile file = {};
        file.info = std::move(info);

        if (RunDetection(rules, result.mode, file))
        {
            result.files.push_back(std::move(file));
            result.count.detected++;
            SendProgress(result, path, onProgress);
            return;
        }

        if (RunSuspected(rules, result.mode, file))
        {
            result.files.push_back(std::move(file));
            result.count.suspicious++;
        }

        SendProgress(result, path, onProgress);
    }

}

bool ScanPaths(const ScanRules& rules, const ScanTarget& target, ScanResult& result, const ScanCallback& onProgress)
{
    result.mode = target.mode;
    const int maxDepth = GetMaxDepth(result.mode);

    for (const auto& path : target.paths)
    {
        const fs::path root(path);

        std::error_code ec;
        if (!fs::exists(root, ec) || !fs::is_directory(root, ec))
        {
            continue;
        }

        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        if (ec) { continue; }

        while (it != end)
        {
            const fs::directory_entry entry = *it;

            std::error_code typeError;
            const bool isDir = entry.is_directory(typeError);

            typeError.clear();
            const bool isFile = entry.is_regular_file(typeError);

            if (isDir)
            {
                if (IsReparse(entry.path().wstring()) || (maxDepth >= 0 && it.depth() >= maxDepth))
                {
                    it.disable_recursion_pending();
                }
            }

            if (isFile && !IsReparse(entry.path().wstring()))
            {
                ScanOneFile(rules, entry.path().wstring(), result, onProgress);
            }

            it.increment(ec);
            if (ec) { continue; }
        }
    }

    return true;
}







