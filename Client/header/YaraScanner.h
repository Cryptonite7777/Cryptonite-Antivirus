#pragma once

#include "ScanTypes.h"

bool MatchRules(const RuleSet& ruleSet, ScanMode mode, const std::wstring& filePath, std::vector<RuleHit>& hits, int& yaraCode);
