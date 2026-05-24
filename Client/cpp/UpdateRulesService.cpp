#include "UpdateRulesService.h"

#include <Windows.h>

#include "ConfigData.h"
#include "SecurityUtils.h"
#include "UpdateChecker.h"
#include "UpdatePlanner.h"
#include "UpdateStorage.h"
#include "WinHttpClient.h"
#include "Path.h"
#include "JsonIO.h"

namespace
{
    static bool HasRulesLayout(const std::wstring& basePath)
    {
        for (const auto* dir : ConfigData::Yara::kRuleDirs)
        {
            if (!UpdateStorage::HasYarFile(basePath + L"\\" + dir))
            {
                return false;
            }
        }

        return true;
    }

    static Status DownloadRules(WinHttpClient& httpClient, const Package& rulesPackage, const std::wstring& zipPath)
    {
        DownloadTokenResult tokenResult = httpClient.RequestDownloadToken(rulesPackage.fileId);
        if (!tokenResult.status.ok)
        {
            return tokenResult.status;
        }

        return httpClient.DownloadFile(tokenResult.token, zipPath);
    }

    static Status VerifyRulesHash(const std::wstring& zipPath, const std::string& expectedHash)
    {
        std::string actualHash;
        Status status = CalculateFileSha256(zipPath, actualHash);
        if (!status.ok)
        {
            return status;
        }

        if (actualHash != expectedHash)
        {
            return ErrorStatus(ErrorCode::ZipHashMismatch, "rules package hash mismatch");
        }

        return OkStatus();
    }

    static Status KeepLocalRulesOnFailure(bool scanReady, ErrorCode code, const std::string& message)
    {
        if (scanReady)
        {
            return OkStatus();
        }

        return ErrorStatus(code, message);
    }
}

namespace UpdateRulesService
{
    Status Run(WinHttpClient& httpClient, const Package& rulesPackage, SettingData& userData)
    {
        const bool scanReady = UpdateChecker::CanScan();
        const bool needRulesUpdate = UpdatePlanner::CheckVersion(userData.rulesVersion, rulesPackage.version);

        if (!needRulesUpdate && UpdateChecker::HasRules())
        {
            return OkStatus();
        }

        Status status = UpdateStorage::DeleteDir(GetAppPaths().stagingRulesDir);
        if (!status.ok)
        {
            return status;
        }

        status = UpdateStorage::CreateDir(GetAppPaths().stagingRulesDir);
        if (!status.ok)
        {
            return status;
        }

        const std::wstring rulesZipPath = GetAppPaths().stagingRulesDir + L"\\" + ConfigData::Update::kRulesZip;
        const std::wstring rulesTempPath = GetAppPaths().stagingRulesDir + L"\\" + ConfigData::Update::kTempDir;

        status = DownloadRules(httpClient, rulesPackage, rulesZipPath);
        if (!status.ok)
        {
            return KeepLocalRulesOnFailure(scanReady, ErrorCode::RulesUpdateFailed, "rules download failed");
        }

        status = VerifyRulesHash(rulesZipPath, rulesPackage.sha256);
        if (!status.ok)
        {
            return KeepLocalRulesOnFailure(scanReady, ErrorCode::RulesUpdateFailed, status.message);
        }

        status = UpdateStorage::DeleteDir(rulesTempPath);
        if (!status.ok)
        {
            return status;
        }

        status = UpdateStorage::CreateDir(rulesTempPath);
        if (!status.ok)
        {
            return status;
        }

        status = UpdateStorage::UnzipFile(rulesZipPath, rulesTempPath);
        DeleteFileW(rulesZipPath.c_str());
        if (!status.ok)
        {
            return KeepLocalRulesOnFailure(scanReady, ErrorCode::RulesUpdateFailed, status.message);
        }

        if (!HasRulesLayout(rulesTempPath))
        {
            return KeepLocalRulesOnFailure(scanReady, ErrorCode::RulesMissing, "rules package layout mismatch");
        }

        status = UpdateStorage::ReplaceDir(rulesTempPath, GetAppPaths().rulesDir);
        if (!status.ok)
        {
            return KeepLocalRulesOnFailure(scanReady, ErrorCode::RulesUpdateFailed, status.message);
        }

        UpdateStorage::DeleteDir(GetAppPaths().cacheDir);
        UpdateStorage::CreateDir(GetAppPaths().cacheDir);

        userData.rulesVersion = rulesPackage.version;
        status = SaveSettingData(userData);
        if (!status.ok)
        {
            return status;
        }

        UpdateStorage::DeleteDir(GetAppPaths().stagingDir);
        return OkStatus();
    }
}

















