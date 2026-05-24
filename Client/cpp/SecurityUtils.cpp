#include <Windows.h>
#include <bcrypt.h>
#include <Softpub.h>
#include <mscat.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <vector>
#include <string>

#include <VMProtectSDK.h>
#include <nlohmann/json.hpp>

#include "ConfigData.h"
#include "ReleaseMetadata.h"
#include "SecurityUtils.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Wintrust.lib")

namespace
{
    static std::string BytesToHex(const BYTE* bytes, DWORD size)
    {
        std::string out;
        out.reserve(size * 2);

        char hex[3] = {};
        for (DWORD i = 0; i < size; ++i)
        {
            sprintf_s(hex, sizeof(hex), "%02x", bytes[i]);
            out += hex;
        }

        return out;
    }

    static LONG VerifyTrust(WINTRUST_DATA& data)
    {
        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        const LONG status = WinVerifyTrust(nullptr, &policy, &data);

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &data);
        return status;
    }

    static bool VerifyEmbedSign(const std::wstring& path)
    {
        WINTRUST_FILE_INFO fileInfo = {};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = path.c_str();

        WINTRUST_DATA trust = {};
        trust.cbStruct = sizeof(trust);
        trust.dwUIChoice = WTD_UI_NONE;
        trust.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust.dwUnionChoice = WTD_CHOICE_FILE;
        trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        trust.pFile = &fileInfo;

        if (VerifyTrust(trust) != ERROR_SUCCESS)
        {
            return false;
        }

        return true;
    }

    static std::wstring MakeCatalogTag(const std::vector<unsigned char>& hash)
    {
        std::wstring text;

        wchar_t hex[3] = {};
        for (unsigned char ch : hash)
        {
            swprintf_s(hex, L"%02X", ch);
            text += hex;
        }

        return text;
    }


    static bool VerifyCatalogSign(const std::wstring& path)
    {
        // catalog handle
        HCATADMIN admin = nullptr;
        if (!CryptCATAdminAcquireContext(&admin, nullptr, 0))
        {
            return false;
        }

        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
        {
            CryptCATAdminReleaseContext(admin, 0);
            return false;
        }

        // hash 크기 받기
        DWORD hashSize = 0;
        CryptCATAdminCalcHashFromFileHandle(file, &hashSize, nullptr, 0);
        if (hashSize == 0)
        {
            CloseHandle(file);
            CryptCATAdminReleaseContext(admin, 0);
            return false;
        }

        // hash 데이터 받기 
        std::vector<unsigned char> hash(hashSize);
        if (!CryptCATAdminCalcHashFromFileHandle(file, &hashSize, hash.data(), 0))
        {
            CloseHandle(file);
            CryptCATAdminReleaseContext(admin, 0);
            return false;
        }

        // catalog 파일 이름 가져오기
        HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), hashSize, 0, nullptr);
        if (!cat)
        {
            CloseHandle(file);
            CryptCATAdminReleaseContext(admin, 0);
            return false;
        }

        CATALOG_INFO catalog = {};
        catalog.cbStruct = sizeof(catalog);

        if (!CryptCATCatalogInfoFromContext(cat, &catalog, 0))
        {
            CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            CloseHandle(file);
            CryptCATAdminReleaseContext(admin, 0);
            return false;
        }

        // 찾은 catalog 서명이 유효한지 확인
        const std::wstring memberTag = MakeCatalogTag(hash);

        WINTRUST_CATALOG_INFO catalogInfo = {};
        catalogInfo.cbStruct = sizeof(catalogInfo);
        catalogInfo.pcwszCatalogFilePath = catalog.wszCatalogFile;
        catalogInfo.pcwszMemberTag = memberTag.c_str();
        catalogInfo.pcwszMemberFilePath = path.c_str();
        catalogInfo.hMemberFile = file;
        catalogInfo.pbCalculatedFileHash = hash.data();
        catalogInfo.cbCalculatedFileHash = hashSize;

        WINTRUST_DATA trust = {};
        trust.cbStruct = sizeof(trust);
        trust.dwUIChoice = WTD_UI_NONE;
        trust.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust.dwUnionChoice = WTD_CHOICE_CATALOG;
        trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        trust.pCatalog = &catalogInfo;

        const bool ok = VerifyTrust(trust) == ERROR_SUCCESS;
        CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        CloseHandle(file);
        CryptCATAdminReleaseContext(admin, 0);
        return ok;
    }

    // https://learn.microsoft.com/ko-kr/windows/win32/seccng/creating-a-hash-with-cng 
    Status ComputeHmacSha256Hex(const std::string& key, const std::string& payload, std::string& outResult)
    {
        /*
        BCryptOpenAlgorithmProvider :   사용할 알고리즘 설정 , 알고리즘 핸들 반환 
        BCryptGetProperty :             알고리즘에 필요한 내부 object 크기 및 최종 hash 결과 크기 조회 
        BCryptCreateHash :              hmac 계산에 사용할 key 입력, 실제 hash 계산용 handle 생성
        BCryptHashData :                sha256 hmac에 사용할 payload 입력
        BCryptFinishHash :              최종 hash 결과를 바이트 배열로 반환 받음 
        BytesToHex :                    바이트 배열로 저장된 hash 결과를 hex 문자열로 변환
        */
        BCRYPT_ALG_HANDLE algorithm = NULL;
        BCRYPT_HASH_HANDLE hashHandle = NULL;
        DWORD objectLength = 0;
        DWORD hashLength = 0;
        DWORD bytesCopied = 0;
        NTSTATUS status = 0;

        std::vector<BYTE> hashObject;
        std::vector<BYTE> hashBuffer;

        status = BCryptOpenAlgorithmProvider(
            &algorithm,
            BCRYPT_SHA256_ALGORITHM,
            NULL,
            BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (status < 0)
        {
            return ErrorStatus(ErrorCode::HmacFailed, "hmac algorithm open failed");
        }

        status = BCryptGetProperty(
            algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength),
            &bytesCopied,
            0);
        if (status < 0)
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::HmacFailed, "hmac object length query failed");
        }

        status = BCryptGetProperty(
            algorithm,
            BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hashLength),
            sizeof(hashLength),
            &bytesCopied,
            0);
        if (status < 0)
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::HmacFailed, "hmac hash length query failed");
        }

        hashObject.resize(objectLength);
        hashBuffer.resize(hashLength);

        status = BCryptCreateHash(
            algorithm,
            &hashHandle,
            hashObject.data(),
            objectLength,
            reinterpret_cast<PUCHAR>(const_cast<char*>(key.data())),
            static_cast<ULONG>(key.size()),
            0);
        if (status < 0)
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::HmacFailed, "hmac create hash failed");
        }

        status = BCryptHashData(
            hashHandle,
            reinterpret_cast<PUCHAR>(const_cast<char*>(payload.data())),
            static_cast<ULONG>(payload.size()),
            0);
        if (status < 0)
        {
            BCryptDestroyHash(hashHandle);
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::HmacFailed, "hmac hash data failed");
        }

        status = BCryptFinishHash(
            hashHandle,
            hashBuffer.data(),
            hashLength,
            0);
        BCryptDestroyHash(hashHandle);
        BCryptCloseAlgorithmProvider(algorithm, 0);

        if (status < 0)
        {
            return ErrorStatus(ErrorCode::HmacFailed, "hmac finish hash failed");
        }

        outResult = BytesToHex(hashBuffer.data(), hashLength);
        return OkStatus();
    }
}

namespace
{
    /*
            실제 데이터는 보안상 제거 했습니다.
            아래 배열은 실제 사용시 암호화에 사용 실제 키 값을 기입 해야합니다.
    */
    constexpr unsigned char kKeyA[] = { 0x00 };
    constexpr unsigned char kKeyB[] = { 0x00 };
    constexpr unsigned char kKeyC[] = { 0x00 };

    constexpr size_t kEncKeySize = 32;

    static void BuildEncKey(unsigned char* key, size_t keySize)
    {

        for (size_t i = 0; i < keySize; i++)
        {
            const unsigned char a = kKeyA[i % sizeof(kKeyA)];
            const unsigned char b = kKeyB[(i + 3) % sizeof(kKeyB)];
            const unsigned char c = kKeyC[(i + 5) % sizeof(kKeyC)];
            const unsigned char mix = static_cast<unsigned char>((i * 7) + 0x5D);

            key[i] = a ^ b ^ c ^ mix;
        }
    }

    static unsigned char MakeEncByte(const unsigned char* key, size_t keySize, unsigned char seed, size_t index)
    {
        const unsigned char encByte = key[(index + seed) % keySize] ^ static_cast<unsigned char>(seed + index * 31);
        return encByte;
    }

    static bool DecodeText(const unsigned char* data, size_t size, std::string& outText)
    {
        outText.clear();

        if (!data || size <= 1)
        {
            return false;
        }

        VMProtectBeginVirtualization("static bool DecodeText(const unsigned char* data, size_t size, std::string& outText)");

        unsigned char key[kEncKeySize] = {};
        BuildEncKey(key, sizeof(key));

        const unsigned char seed = data[0];
        const size_t textSize = size - 1; // 첫 byte는 seed data 

        outText.resize(textSize);

        for (size_t i = 0; i < textSize; i++)
        {
            outText[i] = static_cast<char>(data[i + 1] ^ MakeEncByte(key, sizeof(key), seed, i));
        }

        SecureZeroMemory(key, sizeof(key));

        VMProtectEnd();
        return true;
    }
}

bool HasValidSign(const std::wstring& path)
{

    if (VerifyEmbedSign(path))
    {
        return true;
    }

    if (VerifyCatalogSign(path))
    {
        return true;
    }

    return false;
}

bool LoadText(const unsigned char* data, size_t size, std::string& outText)
{

    const bool result = DecodeText(data, size, outText);
    return result;
}

bool LoadText(const unsigned char* data, size_t size, std::wstring& outText)
{
    std::string text;
    bool result = false;
    if (DecodeText(data, size, text))
    {
        outText.clear();
        outText.reserve(text.size());

        for (unsigned char ch : text)
        {
            outText.push_back(static_cast<wchar_t>(ch));
        }

        ClearText(text);
        result = true;
    }

    return result;
}

void ClearText(std::string& text)
{
    if (text.empty())
    {
        return;
    }

    SecureZeroMemory(text.data(), text.size());
    text.clear();

}

void ClearText(std::wstring& text)
{
    if (text.empty())
    {
        return;
    }

    SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
    text.clear();

}

Status CalculateFileSha256(const std::wstring& filePath, std::string& outHexHash)
{
    HANDLE fileHandle = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        return ErrorStatus(ErrorCode::FileOpenFailed, "file open failed");
    }

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hashHandle = NULL;
    DWORD objectLength = 0;
    DWORD hashLength = 0;
    DWORD bytesCopied = 0;
    NTSTATUS status = 0;
    std::vector<BYTE> hashObject;
    std::vector<BYTE> hashBuffer;

    status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
    {
        CloseHandle(fileHandle);
        return ErrorStatus(ErrorCode::HmacFailed, "sha256 algorithm open failed");
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectLength),
        sizeof(objectLength),
        &bytesCopied,
        0);
    if (status < 0)
    {
        CloseHandle(fileHandle);
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return ErrorStatus(ErrorCode::HmacFailed, "sha256 object length query failed");
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hashLength),
        sizeof(hashLength),
        &bytesCopied,
        0);
    if (status < 0)
    {
        CloseHandle(fileHandle);
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return ErrorStatus(ErrorCode::HmacFailed, "sha256 hash length query failed");
    }

    hashObject.resize(objectLength);
    hashBuffer.resize(hashLength);

    status = BCryptCreateHash(
        algorithm,
        &hashHandle,
        hashObject.data(),
        objectLength,
        NULL,
        0,
        0);
    if (status < 0)
    {
        CloseHandle(fileHandle);
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return ErrorStatus(ErrorCode::HmacFailed, "sha256 create hash failed");
    }

    BYTE buffer[4096] = {};
    DWORD bytesRead = 0;

    while (true)
    {
        if (!ReadFile(fileHandle, buffer, sizeof(buffer), &bytesRead, NULL))
        {
            CloseHandle(fileHandle);
            BCryptDestroyHash(hashHandle);
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::FileReadFailed, "sha256 file read failed");
        }

        if (bytesRead == 0)
        {
            break;
        }

        status = BCryptHashData(hashHandle, buffer, bytesRead, 0);
        if (status < 0)
        {
            CloseHandle(fileHandle);
            BCryptDestroyHash(hashHandle);
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return ErrorStatus(ErrorCode::HmacFailed, "sha256 hash data failed");
        }
    }

    CloseHandle(fileHandle);

    status = BCryptFinishHash(hashHandle, hashBuffer.data(), hashLength, 0);
    BCryptDestroyHash(hashHandle);
    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status < 0)
    {
        return ErrorStatus(ErrorCode::HmacFailed, "sha256 finish hash failed");
    }

    outHexHash = BytesToHex(hashBuffer.data(), hashLength);
    return OkStatus();
}

Status BuildRequestSignature(const std::string& fileId, const std::string& nonce, long long timestamp, std::string& outSignature)
{
    VMProtectBeginVirtualization("Status BuildRequestSignature(const std::string& fileId, const std::string& nonce, long long timestamp, std::string& outSignature)");

    const std::string payload = fileId + ":" + nonce + ":" + std::to_string(timestamp);

    std::string secret;
    Status result = OkStatus();

    if (!LoadText(ConfigData::EncApp::kDownloadSecret, sizeof(ConfigData::EncApp::kDownloadSecret), secret))
    {
        result = ErrorStatus(ErrorCode::HmacFailed, "download secret load failed");
    }
    else
    {
        result = ComputeHmacSha256Hex(secret, payload, outSignature);
        ClearText(secret);
    }

    VMProtectEnd();
    return result;
}

Status GenerateNonce(std::string& outNonce)
{
    BYTE buffer[16] = {};
    NTSTATUS status = BCryptGenRandom(
        NULL,
        buffer,
        static_cast<ULONG>(sizeof(buffer)),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        return ErrorStatus(ErrorCode::RandomFailed, "nonce generation failed");
    }

    outNonce = BytesToHex(buffer, static_cast<DWORD>(sizeof(buffer)));
    return OkStatus();
}

Status VerifyReleaseInfoSig(const ReleaseInfo& releaseInfo)
{
    VMProtectBeginVirtualization("Status VerifyReleaseInfoSig(const ReleaseInfo& releaseInfo)");

    nlohmann::json manifestJson;
    manifestJson["release_id"] = releaseInfo.releaseId;
    manifestJson["artifacts"] = nlohmann::json::array(); 

    for (size_t i = 0; i < releaseInfo.packages.size(); i++)
    {
        const Package& package = releaseInfo.packages[i];
        nlohmann::json item;
        item["component"] =             package.component;
        item["version"] =               package.version;
        item["file_id"] =               package.fileId;
        item["sha256"] =                package.sha256;
        item["entry_sha256"] =          package.entrySha256.empty() ? nlohmann::json(nullptr) : nlohmann::json(package.entrySha256);
        item["size"] =                  package.size;
        item["min_client_version"] =    package.minClientVersion;

        manifestJson["artifacts"].push_back(item);
    }

    std::string secret;
    std::string result;
    Status status = OkStatus();

    if (!LoadText(ConfigData::EncApp::kMetadataSecret, sizeof(ConfigData::EncApp::kMetadataSecret), secret))
    {
        status = ErrorStatus(ErrorCode::HmacFailed, "metadata secret load failed");
    }
    else
    {
        status = ComputeHmacSha256Hex(secret, manifestJson.dump(), result);
        ClearText(secret);
    }

    if (status.ok && result != releaseInfo.metadataSignature)
    {
        status = ErrorStatus(ErrorCode::ManifestSignatureInvalid, "manifest signature mismatch");
    }

    VMProtectEnd();
    return status;
}




