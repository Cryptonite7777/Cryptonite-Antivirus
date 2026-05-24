#pragma once

#include <string>
#include "AppStatus.h"

namespace UpdateStorage
{
    bool FileExists(const std::wstring& filePath);
    bool HasYarFile(const std::wstring& dirPath);

    Status DeleteDir(const std::wstring& dirPath);
    Status CreateDir(const std::wstring& dirPath);
    Status UnzipFile(const std::wstring& zipPath, const std::wstring& destDir);
    Status ReplaceDir(const std::wstring& sourceDir, const std::wstring& destDir);
    Status CopyDir(const std::wstring& sourceDir, const std::wstring& destDir);
}


