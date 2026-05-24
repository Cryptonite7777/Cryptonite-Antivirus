#pragma once

#include <string>

enum class ErrorCode
{
    None = 0,
    InvalidArgument,
    PathInitFailed,
    DirectoryCreateFailed,
    DirectoryDeleteFailed,
    DirectoryMoveFailed,
    FileOpenFailed,
    FileWriteFailed,
    FileReadFailed,
    FileCopyFailed,
    HttpSessionFailed,
    HttpConnectFailed,
    HttpRequestFailed,
    HttpSendFailed,
    HttpReceiveFailed,
    HttpStatusFailed,
    JsonParseFailed,
    ManifestInvalid,
    ManifestSignatureInvalid,
    HmacFailed,
    RandomFailed,
    TokenRequestFailed,
    DownloadFailed,
    ZipHashMismatch,
    ExtractFailed,
    EntryHashMismatch,
    SettingLoadFailed,
    SettingSaveFailed,
    RulesMissing,
    RulesUpdateFailed,
    AppUpdateFailed,
    AppUpdateSkipped,
    UpdaterLaunchFailed
};

struct Status
{
    bool ok;
    ErrorCode code;
    std::string message;
};

inline Status OkStatus()
{
    return { true, ErrorCode::None, "" };
}

inline Status ErrorStatus(ErrorCode code, const std::string& message)
{
    return { false, code, message };
}


