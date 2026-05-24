#include "UpdatePlanner.h"

#include <sstream>
#include <vector>

namespace
{
    constexpr size_t kMaxVersionParts = 3;
}

static std::vector<int> SplitVersionParts(const std::string& versionText)
{
    std::vector<int> versionParts;
    std::stringstream versionStream(versionText);
    std::string currentPart;

    while (std::getline(versionStream, currentPart, '.'))
    {
        versionParts.push_back(currentPart.empty() ? 0 : std::stoi(currentPart));
        if (versionParts.size() == kMaxVersionParts)
        {
            break;
        }
    }

    while (versionParts.size() < kMaxVersionParts)
    {
        versionParts.push_back(0);
    }

    return versionParts;
}

namespace UpdatePlanner
{
    bool CheckVersion(const std::string& currentVersion, const std::string& targetVersion)
    {
        std::vector<int> currentVersionParts = SplitVersionParts(currentVersion);
        std::vector<int> targetVersionParts = SplitVersionParts(targetVersion);

        for (size_t i = 0; i < kMaxVersionParts; i++)
        {
            int currentValue = currentVersionParts[i];
            int targetValue = targetVersionParts[i];

            if (currentValue < targetValue)
            {
                return true;
            }

            if (currentValue > targetValue)
            {
                return false;
            }
        }

        return false;
    }
}

