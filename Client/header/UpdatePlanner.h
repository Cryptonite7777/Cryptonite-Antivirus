#pragma once

#include <string>

namespace UpdatePlanner
{
    // targetVersion이 currentVersion 보다 높으면 true 반환, 같거나 낮으면 false 반환
    bool CheckVersion(const std::string& currentVersion, const std::string& targetVersion);
}

