#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <mscat.h>
#include <softpub.h>
#include <wintrust.h>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace proc_audit {

namespace fs = std::filesystem;

inline bool localFilePath(const fs::path& path) {
    const auto drive = path.root_name().wstring();
    if (!path.is_absolute() || drive.size() != 2 || drive.back() != L':') return false;
    const UINT type = GetDriveTypeW(path.root_path().c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE && type != DRIVE_CDROM && type != DRIVE_RAMDISK) return false;
    fs::path part = path.root_path();
    for (const auto& component : path.relative_path()) {
        if (component == L"." || component == L".." || component.native().find(L':') != std::wstring::npos) return false;
        part /= component;
        const DWORD attr = GetFileAttributesW(part.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE))) return false;
    }
    return true;
}

struct FileHandle {
    HANDLE value;
    ~FileHandle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

struct CatalogAdmin {
    HCATADMIN value = nullptr;
    ~CatalogAdmin() { if (value) CryptCATAdminReleaseContext(value, 0); }
};

inline LONG verify(DWORD choice, WINTRUST_FILE_INFO* file, WINTRUST_CATALOG_INFO* catalog) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    data.dwUnionChoice = choice;
    if (choice == WTD_CHOICE_FILE) data.pFile = file;
    else data.pCatalog = catalog;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG verified = WinVerifyTrust(nullptr, &action, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &data);
    return verified;
}

struct Signature {
    const char* status;
    const char* source;
};

inline Signature explain(LONG code, const char* source) {
    switch (code) {
        case ERROR_SUCCESS: return {"trusted", source};
        case TRUST_E_BAD_DIGEST: return {"invalid_digest", source};
        case CERT_E_REVOKED: return {"revoked", source};
        default: return {"trust_unconfirmed", source};
    }
}

inline std::optional<Signature> catalogSignature(const fs::path& path, HANDLE file, const wchar_t* algorithm) {
    CatalogAdmin admin;
    if (!CryptCATAdminAcquireContext2(&admin.value, nullptr, algorithm, nullptr, 0))
        return Signature{"trust_unconfirmed", "catalog"};
    DWORD size = 0;
    if (!SetFilePointerEx(file, {}, nullptr, FILE_BEGIN) ||
        !CryptCATAdminCalcHashFromFileHandle2(admin.value, file, &size, nullptr, 0) || size == 0 || size > 128)
        return Signature{"trust_unconfirmed", "catalog"};
    std::vector<BYTE> hash(size);
    if (!SetFilePointerEx(file, {}, nullptr, FILE_BEGIN) ||
        !CryptCATAdminCalcHashFromFileHandle2(admin.value, file, &size, hash.data(), 0) || size != hash.size())
        return Signature{"trust_unconfirmed", "catalog"};
    const wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring tag;
    for (BYTE byte : hash) {
        tag.push_back(hex[byte >> 4]);
        tag.push_back(hex[byte & 15]);
    }
    std::optional<Signature> result;
    HCATINFO catalog = CryptCATAdminEnumCatalogFromHash(admin.value, hash.data(), size, 0, nullptr);
    for (unsigned attempt = 0; catalog && attempt < 16; ++attempt) {
        CATALOG_INFO info{};
        info.cbStruct = sizeof(info);
        LONG status = TRUST_E_SUBJECT_NOT_TRUSTED;
        if (CryptCATCatalogInfoFromContext(catalog, &info, 0) && localFilePath(info.wszCatalogFile)) {
            WINTRUST_CATALOG_INFO data{};
            data.cbStruct = sizeof(data);
            data.pcwszCatalogFilePath = info.wszCatalogFile;
            data.pcwszMemberTag = tag.c_str();
            data.pcwszMemberFilePath = path.c_str();
            data.hMemberFile = file;
            data.pbCalculatedFileHash = hash.data();
            data.cbCalculatedFileHash = size;
            data.hCatAdmin = admin.value;
            status = verify(WTD_CHOICE_CATALOG, nullptr, &data);
        }
        result = explain(status, "catalog");
        if (status == ERROR_SUCCESS || attempt == 15) {
            CryptCATAdminReleaseCatalogContext(admin.value, catalog, 0);
            break;
        }
        catalog = CryptCATAdminEnumCatalogFromHash(admin.value, hash.data(), size, 0, &catalog);
    }
    return result;
}

inline Signature authenticode(const fs::path& path) {
    if (!localFilePath(path)) return {"unavailable", ""};
    const FileHandle file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (file.value == INVALID_HANDLE_VALUE) return {"unavailable", ""};
    WINTRUST_FILE_INFO data{};
    data.cbStruct = sizeof(data);
    data.pcwszFilePath = path.c_str();
    data.hFile = file.value;
    const LONG embedded = verify(WTD_CHOICE_FILE, &data, nullptr);
    if (embedded == ERROR_SUCCESS) return {"trusted", "embedded"};
    const auto sha256 = catalogSignature(path, file.value, BCRYPT_SHA256_ALGORITHM);
    if (sha256 && std::string_view(sha256->status) == "trusted") return *sha256;
    const auto sha1 = catalogSignature(path, file.value, BCRYPT_SHA1_ALGORITHM);
    if (sha1 && std::string_view(sha1->status) == "trusted") return *sha1;
    if (embedded != TRUST_E_NOSIGNATURE && embedded != TRUST_E_SUBJECT_FORM_UNKNOWN)
        return explain(embedded, "embedded");
    if (sha256) return *sha256;
    if (sha1) return *sha1;
    return {"unsigned", ""};
}

} // namespace proc_audit
