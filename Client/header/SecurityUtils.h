#pragma once

#include <string>

#include "AppStatus.h"

struct ReleaseInfo;

Status CalculateFileSha256(const std::wstring& filePath, std::string& outHexHash);
Status BuildRequestSignature(const std::string& fileId, const std::string& nonce, long long timestamp, std::string& outSignature);
Status GenerateNonce(std::string& outNonce);
Status VerifyReleaseInfoSig(const ReleaseInfo& releaseInfo);
bool HasValidSign(const std::wstring& path);

bool LoadText(const unsigned char* data, size_t size, std::string& outText);
bool LoadText(const unsigned char* data, size_t size, std::wstring& outText);
void ClearText(std::string& text);
void ClearText(std::wstring& text);




