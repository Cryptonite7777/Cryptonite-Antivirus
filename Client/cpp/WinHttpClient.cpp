#include <ctime>

#include <nlohmann/json.hpp>

#include "ConfigData.h"
#include "SecurityUtils.h"
#include "WinHttpClient.h"

#pragma comment(lib, "winhttp.lib")

using json = nlohmann::json;

WinHttpClient::WinHttpClient() : m_hSession(NULL), m_hConnect(NULL)
{
    std::wstring userAgent;
    if (!LoadText(ConfigData::EncApp::kUserAgent, sizeof(ConfigData::EncApp::kUserAgent), userAgent))
    {
        return;
    }

    m_hSession = WinHttpOpen(
        userAgent.c_str(),
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    ClearText(userAgent);

    if (!m_hSession)
    {
        return;
    }

    std::wstring serverHost;
    if (!LoadText(ConfigData::EncApp::kServerHost, sizeof(ConfigData::EncApp::kServerHost), serverHost))
    {
        return;
    }

    m_hConnect = WinHttpConnect(
        m_hSession,
        serverHost.c_str(),
        ConfigData::App::kServerPort,
        0);
    ClearText(serverHost);
}

WinHttpClient::~WinHttpClient()
{
    if (m_hConnect)
    {
        WinHttpCloseHandle(m_hConnect);
    }

    if (m_hSession)
    {
        WinHttpCloseHandle(m_hSession);
    }
}

Status WinHttpClient::GetMetadataJson(std::string& metadataJson)
{
    std::wstring metadataPath;
    if (!LoadText(ConfigData::EncApp::kMetadataPath, sizeof(ConfigData::EncApp::kMetadataPath), metadataPath))
    {
        return ErrorStatus(ErrorCode::HttpRequestFailed, "metadata path load failed");
    }

    std::vector<BYTE> responseBuffer;
    Status status = SendGet(metadataPath, responseBuffer);
    ClearText(metadataPath);
    if (!status.ok)
    {
        return status;
    }

    metadataJson.assign(responseBuffer.begin(), responseBuffer.end());
    return OkStatus();
}

DownloadTokenResult WinHttpClient::RequestDownloadToken(const std::string& fileId)
{
    DownloadTokenResult result = {};
    result.status = OkStatus();
    result.expiresInSec = 0;

    std::string nonce;
    Status status = GenerateNonce(nonce);
    if (!status.ok)
    {
        result.status = status;
        return result;
    }

    const long long timestamp = static_cast<long long>(time(NULL));
    std::string signature;
    status = BuildRequestSignature(fileId, nonce, timestamp, signature);
    if (!status.ok)
    {
        result.status = status;
        return result;
    }

    json payload;
    payload["file_id"] = fileId;
    payload["nonce"] = nonce;
    payload["timestamp"] = timestamp;
    payload["signature"] = signature;

    std::wstring tokenPath;
    if (!LoadText(ConfigData::EncApp::kDownloadTokenPath, sizeof(ConfigData::EncApp::kDownloadTokenPath), tokenPath))
    {
        result.status = ErrorStatus(ErrorCode::HttpRequestFailed, "download token path load failed");
        return result;
    }

    std::vector<BYTE> responseBuffer;
    status = SendPostJson(tokenPath, payload.dump(), responseBuffer);
    ClearText(tokenPath);
    if (!status.ok)
    {
        result.status = ErrorStatus(ErrorCode::TokenRequestFailed, status.message);
        return result;
    }

    try
    {
        std::string responseText(responseBuffer.begin(), responseBuffer.end());
        json responseJson = json::parse(responseText);
        result.token = responseJson.at("token").get<std::string>();
        result.expiresInSec = responseJson.at("expires_in_sec").get<int>();
    }
    catch (...)
    {
        result.status = ErrorStatus(ErrorCode::JsonParseFailed, "token response parse failed");
    }

    return result;
}

Status WinHttpClient::DownloadFile(const std::string& token, const std::wstring& filePath)
{
    std::wstring requestPath;
    if (!LoadText(ConfigData::EncApp::kDownloadOncePath, sizeof(ConfigData::EncApp::kDownloadOncePath), requestPath))
    {
        return ErrorStatus(ErrorCode::HttpRequestFailed, "download once path load failed");
    }

    requestPath += std::wstring(token.begin(), token.end());

    std::vector<BYTE> responseBuffer;
    Status status = SendGet(requestPath, responseBuffer);
    ClearText(requestPath);
    if (!status.ok)
    {
        return ErrorStatus(ErrorCode::DownloadFailed, status.message);
    }

    HANDLE fileHandle = CreateFileW(
        filePath.c_str(),
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        return ErrorStatus(ErrorCode::FileWriteFailed, "download file create failed");
    }

    DWORD bytesWritten = 0;
    BOOL writeOk = WriteFile(
        fileHandle,
        responseBuffer.data(),
        static_cast<DWORD>(responseBuffer.size()),
        &bytesWritten,
        NULL);
    CloseHandle(fileHandle);

    if (!writeOk || bytesWritten != responseBuffer.size())
    {
        return ErrorStatus(ErrorCode::FileWriteFailed, "download file write failed");
    }

    return OkStatus();
}

Status WinHttpClient::SendGet(const std::wstring& requestPath, std::vector<BYTE>& responseBuffer)
{
    HINTERNET requestHandle = NULL;
    Status status = OpenRequestHandle(L"GET", requestPath, requestHandle);
    if (!status.ok)
    {
        return status;
    }

    if (!WinHttpSendRequest(
            requestHandle,
            WINHTTP_NO_ADDITIONAL_HEADERS,
            0,
            WINHTTP_NO_REQUEST_DATA,
            0,
            0,
            0))
    {
        WinHttpCloseHandle(requestHandle);
        return ErrorStatus(ErrorCode::HttpSendFailed, "send get request failed");
    }

    status = ReceiveResponse(requestHandle, responseBuffer);
    WinHttpCloseHandle(requestHandle);
    return status;
}

Status WinHttpClient::SendPostJson(const std::wstring& requestPath, const std::string& requestBody, std::vector<BYTE>& responseBuffer)
{
    HINTERNET requestHandle = NULL;
    Status status = OpenRequestHandle(L"POST", requestPath, requestHandle);
    if (!status.ok)
    {
        return status;
    }

    static const wchar_t kHeaders[] = L"Content-Type: application/json\r\n";

    BOOL sendOk = WinHttpSendRequest(
        requestHandle,
        kHeaders,
        static_cast<DWORD>(wcslen(kHeaders)),
        const_cast<char*>(requestBody.data()),
        static_cast<DWORD>(requestBody.size()),
        static_cast<DWORD>(requestBody.size()),
        0);

    if (!sendOk)
    {
        WinHttpCloseHandle(requestHandle);
        return ErrorStatus(ErrorCode::HttpSendFailed, "send post request failed");
    }

    status = ReceiveResponse(requestHandle, responseBuffer);
    WinHttpCloseHandle(requestHandle);
    return status;
}

Status WinHttpClient::OpenRequestHandle(const std::wstring& method, const std::wstring& requestPath, HINTERNET& requestHandle)
{
    requestHandle = NULL;

    if (!m_hSession)
    {
        return ErrorStatus(ErrorCode::HttpSessionFailed, "winhttp session is not initialized");
    }

    if (!m_hConnect)
    {
        return ErrorStatus(ErrorCode::HttpConnectFailed, "winhttp connection is not initialized");
    }

    requestHandle = WinHttpOpenRequest(
        m_hConnect,
        method.c_str(),
        requestPath.c_str(),
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);

    if (!requestHandle)
    {
        return ErrorStatus(ErrorCode::HttpRequestFailed, "request open failed");
    }

    return OkStatus();
}

Status WinHttpClient::ReceiveResponse(HINTERNET requestHandle, std::vector<BYTE>& responseBuffer)
{
    if (!WinHttpReceiveResponse(requestHandle, NULL))
    {
        return ErrorStatus(ErrorCode::HttpReceiveFailed, "response receive failed");
    }

    DWORD statusCode = 0;
    Status status = GetStatusCode(requestHandle, statusCode);
    if (!status.ok)
    {
        return status;
    }

    if (statusCode != 200)
    {
        return ErrorStatus(ErrorCode::HttpStatusFailed, "unexpected http status");
    }

    while (true)
    {
        DWORD bytesAvailable = 0;
        if (!WinHttpQueryDataAvailable(requestHandle, &bytesAvailable))
        {
            return ErrorStatus(ErrorCode::HttpReceiveFailed, "query data available failed");
        }

        if (bytesAvailable == 0)
        {
            break;
        }

        std::vector<BYTE> chunk(bytesAvailable);
        DWORD bytesRead = 0;
        if (!WinHttpReadData(requestHandle, chunk.data(), bytesAvailable, &bytesRead))
        {
            return ErrorStatus(ErrorCode::HttpReceiveFailed, "read response failed");
        }

        responseBuffer.insert(responseBuffer.end(), chunk.begin(), chunk.begin() + bytesRead);
    }

    return OkStatus();
}

Status WinHttpClient::GetStatusCode(HINTERNET requestHandle, DWORD& statusCode)
{
    DWORD size = sizeof(statusCode);

    if (!WinHttpQueryHeaders(
            requestHandle,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &statusCode,
            &size,
            WINHTTP_NO_HEADER_INDEX))
    {
        return ErrorStatus(ErrorCode::HttpStatusFailed, "status code query failed");
    }

    return OkStatus();
}






