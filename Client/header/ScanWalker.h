#pragma once

#include "RuleLoader.h"
#include "ScanTypes.h"

bool ScanPaths(const ScanRules& rules, const ScanTarget& target, ScanResult& result, const ScanCallback& onProgress);
