#include "RuleLoader.h"

#include <Windows.h>
#include <yara.h>

#include <algorithm>
#include <filesystem>
#include <string>
#include <vector>

#include "StringConvert.h"

namespace
{
	namespace fs = std::filesystem;

	struct RuleFile
	{
		std::wstring path;
		std::wstring category;
	};

	static bool gRuleEngineReady = false;

	static void CompilerCallback(int errorLevel, const char* fileName, int lineNumber, const YR_RULE* rule, const char* message, void* userData)
	{
#ifdef SetDebugMode
		(void)rule;
		(void)userData;


		const char* level = (errorLevel == YARA_ERROR_LEVEL_ERROR) ? "ERROR" : "WARNING";
		std::string text = "[compiler ";
		text += level;
		text += "] ";
		text += fileName ? fileName : "<unknown>";
		text += ":";
		text += std::to_string(lineNumber);
		text += " ";
		text += message ? message : "";
		text += "\n";
		OutputDebugStringA(text.c_str());
#endif
	}

	static bool CollectRuleFiles(const std::wstring& dir, std::vector<RuleFile>& ruleFiles)
	{
		/*
			RuleDir를 기준으로 하위 .yar 파일을 RuleFile 구조로 채워 ruleFiles에 원소를 추가 후 오름차순으로 정렬
		*/
		ruleFiles.clear();

		const fs::path root(dir);
		std::error_code ec;
		if (!fs::exists(root, ec) || !fs::is_directory(root, ec))
		{
			return false;
		}

		const std::wstring category = root.filename().wstring();
		fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
		fs::recursive_directory_iterator end;

		while (!ec && it != end)
		{
			const fs::directory_entry entry = *it;

			std::error_code typeError;
			if (entry.is_regular_file(typeError) && !typeError && entry.path().extension() == L".yar")
			{
				RuleFile ruleFile = {};
				ruleFile.path = entry.path().wstring();
				ruleFile.category = category;
				ruleFiles.push_back(ruleFile);
			}

			it.increment(ec);
			if (ec)
			{
				ec.clear();
			}
		}

		std::sort(ruleFiles.begin(), ruleFiles.end(), [](const RuleFile& left, const RuleFile& right)
			{
				return left.path < right.path;
			});

		return !ruleFiles.empty();
	}


	static bool CanUseCache(const std::wstring& cachePath, const std::vector<RuleFile>& ruleFiles)
	{
		/*
			bin 파일 존재 + ruleFiles 없음: 기존 bin 파일을 로드한다
			bin 파일 존재 + ruleFiles 있음: .yar와 bin의 수정 시간을 비교한다
			.yar가 bin보다 최신이면 재컴파일하고 같거나 오래됐으면 기존 bin을 사용한다
		*/
		const fs::path cache(cachePath);
		std::error_code ec;
		if (!fs::exists(cache, ec))
		{
			return false;
		}

		if (ruleFiles.empty())
		{
			return true;
		}

		ec.clear();
		const auto cacheTime = fs::last_write_time(cache, ec);
		if (ec)
		{
			return false;
		}

		for (const auto& ruleFile : ruleFiles)
		{
			ec.clear();
			const auto ruleTime = fs::last_write_time(fs::path(ruleFile.path), ec);
			if (ec || ruleTime > cacheTime)
			{
				return false;
			}
		}
		return true;
	}


	static bool CompileRules(const std::vector<RuleFile>& ruleFiles, YR_RULES** rules)
	{
		YR_COMPILER* compiler = nullptr;
		if (yr_compiler_create(&compiler) != ERROR_SUCCESS)
		{
			return false;
		}

		yr_compiler_set_callback(compiler, CompilerCallback, nullptr);

		bool ok = true;
		for (const auto& ruleFile : ruleFiles)
		{
			FILE* file = nullptr;
			if (_wfopen_s(&file, ruleFile.path.c_str(), L"rb") != 0 || !file)
			{
				ok = false;
				break;
			}

			const std::string category = WStringToUtf8(ruleFile.category);
			const std::string fileName = WStringToUtf8(ruleFile.path);
			const int addResult = yr_compiler_add_file(compiler, file, category.c_str(), fileName.c_str());
			fclose(file);

			if (addResult > 0)
			{
				ok = false;
				break;
			}
		}

		if (ok)
		{
			ok = yr_compiler_get_rules(compiler, rules) == ERROR_SUCCESS;
		}

		yr_compiler_destroy(compiler);
		return ok && *rules;
	}

}

bool InitRuleEngine()
{
	if (gRuleEngineReady)
	{
		return true;
	}

	if (yr_initialize() != ERROR_SUCCESS)
	{
		return false;
	}

	gRuleEngineReady = true;
	return true;
}

void ShutdownRuleEngine()
{
	if (!gRuleEngineReady)
	{
		return;
	}

	yr_finalize();
	gRuleEngineReady = false;
}

bool LoadRuleSet(const RuleLoadOption& option, RuleSet& ruleSet)
{
	/*
		.yar 과 .bin 상태 확인 -> .yar compile & save or bin load 
	*/
	ruleSet = {};
	if (!gRuleEngineReady) { return false; }

	std::vector<RuleFile> ruleFiles;
	CollectRuleFiles(option.dir, ruleFiles);
	ruleSet.rulePaths.reserve(ruleFiles.size());

	for (const auto& ruleFile : ruleFiles)
	{
		ruleSet.rulePaths.push_back(ruleFile.path);
	}

	const fs::path cachePath(option.cachePath);
	std::error_code ec;
	fs::create_directories(cachePath.parent_path(), ec);

	if (CanUseCache(option.cachePath, ruleFiles))
	{
		const std::string path = WStringToUtf8(option.cachePath);
		if (yr_rules_load(path.c_str(), &ruleSet.handle) == ERROR_SUCCESS)
		{
			ruleSet.cache = true;
			return true;
		}
	}

	if (ruleFiles.empty()) { return false; }

	if (!CompileRules(ruleFiles, &ruleSet.handle))
	{
		UnloadRuleSet(ruleSet);
		return false;
	}
	const std::string cachePathText = WStringToUtf8(option.cachePath);
	if (yr_rules_save(ruleSet.handle, cachePathText.c_str()) == ERROR_SUCCESS)
	{
		ruleSet.cache = false;
		return true;
	}

	UnloadRuleSet(ruleSet);
	return false;
}

void UnloadRuleSet(RuleSet& ruleSet)
{
	if (ruleSet.handle)
	{
		yr_rules_destroy(ruleSet.handle);
		ruleSet.handle = nullptr;
	}

	ruleSet.cache = false;
	ruleSet.rulePaths.clear();
}








