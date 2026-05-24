#pragma once

#include "ScanTypes.h"

bool InitRuleEngine();
void ShutdownRuleEngine();
bool LoadRuleSet(const RuleLoadOption& option, RuleSet& ruleSet);
void UnloadRuleSet(RuleSet& ruleSet);
