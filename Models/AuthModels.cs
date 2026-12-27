namespace ElysiumXAuth.Models;

public sealed record AppSettings(
    string AppName,
    string OwnerId,
    string AppSecret,
    string Version,
    bool MaintenanceMode,
    string MaintenanceMessage,
    bool HwidLockDefault,
    bool HwidWhitelistOnly,
    bool HwidStartupEnforce,
    bool AutoDeleteOnHwidFail,
    string DiscordWebhook,
    string AdminUsername,
    string AdminPasswordHash,
    string TokenSecret,
    long UpdatedAt
);

public sealed record AuthUser(
    long Id,
    string Username,
    string PasswordHash,
    string Role,
    string Hwid,
    bool HwidLock,
    long? ExpiresAt,
    bool Banned,
    string BanReason,
    string Note,
    long? LastLoginAt,
    string LastIp,
    long CreatedAt
);

public sealed record LicenseKey(
    long Id,
    string Key,
    string Role,
    int DurationDays,
    string Hwid,
    bool HwidLock,
    bool Used,
    string UsedBy,
    long? UsedAt,
    long? ExpiresAt,
    bool Banned,
    string Note,
    long CreatedAt
);

public sealed record HwidEntry(
    long Id,
    string Hwid,
    string Role,
    long? ExpiresAt,
    bool Banned,
    string BanReason,
    string Note,
    long? LastLoginAt,
    string LastIp,
    long CreatedAt
);

public sealed record BlockedHwid(
    long Id,
    string Hwid,
    string Reason,
    string AttemptedUser,
    string LastIp,
    int AttemptCount,
    long BlockedAt,
    long LastAttemptAt
);

public sealed record AuthLog(
    long Id,
    string Username,
    string Action,
    bool Success,
    string Message,
    string Ip,
    string Hwid,
    long CreatedAt
);

public sealed record DashboardStats(
    int TotalUsers,
    int ActiveUsers,
    int BannedUsers,
    int ExpiredUsers,
    int TotalKeys,
    int UnusedKeys,
    int UsedKeys,
    int TotalHwids,
    int ActiveHwids,
    int BlockedHwids,
    int LoginsLast24h
);

// Client API DTOs
public sealed record ClientInitRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Hwid = null, string? Nonce = null);
public sealed record ClientHwidRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Hwid, string? Nonce = null);
public sealed record ClientLoginRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Username, string? Password, string? Hwid, string? Nonce = null);
public sealed record ClientLicenseRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Key, string? Hwid, string? Nonce = null);
public sealed record ClientRegisterRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Username, string? Password, string? Key, string? Hwid, string? Nonce = null);

// Admin API DTOs
public sealed record AdminLoginRequest(string? Username, string? Password);
public sealed record CreateUserRequest(string? Username, string? Password, string? Role, int DurationDays, bool HwidLock, string? Note, string? Hwid = null);
public sealed record UpdateUserRequest(string? Password, string? Role, long? ExpiresAt, int? AddDays, bool? MakeLifetime, bool? HwidLock, bool? Banned, string? BanReason, string? Note, string? Hwid = null);
public sealed record GenerateKeysRequest(int Count, string? Prefix, string? Role, int DurationDays, bool HwidLock, string? Note, string? Hwid = null);
public sealed record CreateHwidRequest(string? Hwid, string? Role, int DurationDays, string? Note);
public sealed record UpdateHwidRequest(string? Hwid, string? Role, long? ExpiresAt, int? AddDays, bool? MakeLifetime, bool? Banned, string? BanReason, string? Note);
public sealed record UpdateSettingsRequest(
    string? AppName,
    string? Version,
    bool MaintenanceMode,
    string? MaintenanceMessage,
    bool HwidLockDefault,
    string? DiscordWebhook,
    bool? HwidWhitelistOnly = null,
    bool? HwidStartupEnforce = null,
    bool? AutoDeleteOnHwidFail = null
);
public sealed record UpdateHwidPolicyRequest(bool HwidWhitelistOnly, bool HwidStartupEnforce, bool AutoDeleteOnHwidFail);
public sealed record ChangeAdminPasswordRequest(string? CurrentPassword, string? NewPassword, string? NewUsername);
