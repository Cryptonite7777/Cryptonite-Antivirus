#include "YaraScanner.h"

#include <Windows.h>
#include <yara.h>

#include <string>
#include <vector>

#include "StringConvert.h"

namespace
{
    static int GetTimeout(ScanMode mode)
    {
        switch (mode)
        {
        case ScanMode::Quick: return 10;
        case ScanMode::Basic: return 15;
        case ScanMode::Full: return 20;
        default: return 10;
        }
    }

    static RuleHit MakeRuleHit(const YR_RULE* rule)
    {
        RuleHit hit = {};
        hit.ruleName = Utf8ToWString(rule->identifier ? rule->identifier : "unknown");
        hit.category = (rule->ns && rule->ns->name) ? Utf8ToWString(rule->ns->name) : L"unknown";

        const char* tagName = nullptr;
        yr_rule_tags_foreach(rule, tagName)
        {
            hit.tags.push_back(Utf8ToWString(tagName ? tagName : ""));
        }

        return hit;
    }

    static bool HasSameHit(const std::vector<RuleHit>& hits, const RuleHit& hit)
    {
        for (const auto& item : hits)
        {
            if (item.ruleName == hit.ruleName && item.category == hit.category)
            {
                return true;
            }
        }

        return false;
    }

    static int YaraCallback(YR_SCAN_CONTEXT* context, int message, void* messageData, void* userData)
    {
        (void)context;

        if (message != CALLBACK_MSG_RULE_MATCHING || !userData)
        {
            return CALLBACK_CONTINUE;
        }

        auto* hits = static_cast<std::vector<RuleHit>*>(userData);
        auto* rule = static_cast<YR_RULE*>(messageData);
        if (!hits || !rule)
        {
            return CALLBACK_CONTINUE;
        }

        RuleHit hit = MakeRuleHit(rule);
        if (!HasSameHit(*hits, hit))
        {
            hits->push_back(std::move(hit));
        }

        return CALLBACK_CONTINUE;
    }
}

bool MatchRules(const RuleSet& ruleSet, ScanMode mode, const std::wstring& filePath, std::vector<RuleHit>& hits, int& yaraCode)
{
    hits.clear();
    yaraCode = ERROR_SUCCESS;

    if (!ruleSet.handle || filePath.empty())
    {
        yaraCode = ERROR_INVALID_ARGUMENT;
        return false;
    }

    const std::string utf8Path = WStringToUtf8(filePath);
    yaraCode = yr_rules_scan_file(
        ruleSet.handle,
        utf8Path.c_str(),
        SCAN_FLAGS_REPORT_RULES_MATCHING | SCAN_FLAGS_FAST_MODE,
        YaraCallback,
        &hits,
        GetTimeout(mode));

    return yaraCode == ERROR_SUCCESS;
}

