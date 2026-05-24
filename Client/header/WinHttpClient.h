#pragma once
#include <Windows.h>
#include <winhttp.h>
#include <string>
#include <vector>

#include "AppStatus.h"

struct DownloadTokenResult
{
    Status status;
    std::string token;
    int expiresInSec;
};

class WinHttpClient
{
public:
    WinHttpClient();
    ~WinHttpClient();

    Status GetMetadataJson(std::string& metadataJson);
    DownloadTokenResult RequestDownloadToken(const std::string& fileId);
    Status DownloadFile(const std::string& token, const std::wstring& filePath);

private:
    Status SendGet(const std::wstring& requestPath, std::vector<BYTE>& responseBuffer);
    Status SendPostJson(const std::wstring& requestPath, const std::string& requestBody, std::vector<BYTE>& responseBuffer);
    Status OpenRequestHandle(const std::wstring& method, const std::wstring& requestPath, HINTERNET& requestHandle);
    Status ReceiveResponse(HINTERNET requestHandle, std::vector<BYTE>& responseBuffer);
    Status GetStatusCode(HINTERNET requestHandle, DWORD& statusCode);

    HINTERNET m_hSession;
    HINTERNET m_hConnect;
};

