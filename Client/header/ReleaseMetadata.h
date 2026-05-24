#pragma once

#include <string>
#include <vector>

#include "AppStatus.h"

struct Package
{
    std::string component;
    std::string version;
    std::string fileId;
    std::string sha256;
    std::string entrySha256;
    unsigned long long size;
    std::string minClientVersion;
};

struct ReleaseInfo
{
    std::string releaseId;
    std::string channel;
    std::vector<Package> packages;
    std::string metadataSignature;
};

struct ParseReleaseResult
{
    Status status;
    ReleaseInfo releaseInfo;
};

inline const Package* FindArtifact(const ReleaseInfo& releaseInfo, const std::string& component)
{
    for (size_t i = 0; i < releaseInfo.packages.size(); ++i)
    {
        if (releaseInfo.packages[i].component == component)
        {
            return &releaseInfo.packages[i];
        }
    }

    return nullptr;
}

