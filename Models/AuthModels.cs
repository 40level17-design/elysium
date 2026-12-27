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

public sealed record CustomApp(
    long Id,
    string AppName,
    string OwnerId,
    string AppSecret,
    string Version,
    bool MaintenanceMode,
    string MaintenanceMessage,
    string DiscordWebhook,
    bool IsDefault,
    long CreatedAt
);

public sealed record ResellerAccount(
    long Id,
    string Username,
    string PasswordHash,
    long AppId,
    string AppName,
    bool Banned,
    string Note,
    long CreatedAt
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
    long CreatedAt,
    long AppId = 1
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
    long CreatedAt,
    long AppId = 1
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
    long CreatedAt,
    string HwProof = "",
    bool ShadowBanned = false,
    long AppId = 1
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

public sealed record AuthSession(
    string SessionId,
    string Subject,
    string Role,
    string Hwid,
    long IssuedAt,
    long ExpiresAt,
    bool Revoked,
    long LastSeenAt,
    string LastIp,
    string HwProof = "",
    string ManifestHash = "",
    long AppId = 1
);

public sealed record DeviceKey(
    long Id,
    string Hwid,
    string DevicePub,
    string Assurance,
    long CreatedAt,
    long LastSeenAt,
    bool Revoked
);

public sealed record TamperEvent(
    long Id,
    string HwidHash,
    string SessionId,
    string Reason,
    int DetailCode,
    string Ip,
    long CreatedAt
);

public sealed record SoWatermark(
    long Id,
    int SlotId,
    string Subject,
    string Hwid,
    string SessionId,
    string Canary,
    string ElfSha256,
    long CreatedAt
);

public sealed record AuthLog(
    long Id,
    string Username,
    string Action,
    bool Success,
    string Message,
    string Ip,
    string Hwid,
    long CreatedAt,
    long AppId = 1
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
public sealed record ClientInitRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Hwid = null, string? Nonce = null, string? ClientPub = null, string? HwProof = null, string? DevicePub = null, string? DeviceChallenge = null, string? DeviceSig = null, uint DeviceAssurance = 0);
public sealed record ClientHwidRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Hwid, string? Nonce = null, string? ClientPub = null, string? HwProof = null, string? DevicePub = null, string? DeviceChallenge = null, string? DeviceSig = null, uint DeviceAssurance = 0);
public sealed record ClientLoginRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Username, string? Password, string? Hwid, string? Nonce = null, string? ClientPub = null, string? HwProof = null, string? DevicePub = null, string? DeviceChallenge = null, string? DeviceSig = null, uint DeviceAssurance = 0);
public sealed record ClientLicenseRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Key, string? Hwid, string? Nonce = null, string? ClientPub = null, string? HwProof = null, string? DevicePub = null, string? DeviceChallenge = null, string? DeviceSig = null, uint DeviceAssurance = 0);
public sealed record ClientRegisterRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? Username, string? Password, string? Key, string? Hwid, string? Nonce = null, string? ClientPub = null, string? HwProof = null, string? DevicePub = null, string? DeviceChallenge = null, string? DeviceSig = null, uint DeviceAssurance = 0);
public sealed record ClientHeartbeatRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? SessionId, string? Hwid, string? ClientPub, string? Nonce = null, string? HwProof = null, string? ManifestHash = null, string? IntegrityProof = null);
public sealed record ClientPayloadRequest(string? Name, string? OwnerId, string? Secret, string? Version, string? SessionId, string? Hwid, int SlotId, string? ClientPub, string? Nonce = null, string? HwProof = null, string? ManifestHash = null);
public sealed record ClientManifestRequest(string? Name, string? OwnerId, string? Version, string? SessionId, string? Hwid, string? HwProof, string? Nonce = null);
public sealed record ClientTelemetryRequest(string? Name, string? OwnerId, string? Version, string? SessionId, string? Hwid, string? HwProof, string? Reason, int DetailCode, string? Nonce = null);
public sealed record ClientAuditRequest(
    string? Name,
    string? OwnerId,
    string? Version,
    string? SessionId,
    string? Hwid,
    string? HwProof,
    string? AuditType,
    string? AuthType,
    string? Expiry,
    string? PcName,
    string? DeviceUser,
    string? Game,
    string? Ign,
    ulong? Uid,
    string? Arch,
    string? MatchId,
    int? TeamId,
    string? MatchMode,
    string[]? Roster,
    string? OpponentIgn,
    string? OpponentUser,
    string? OpponentPc,
    string? OpponentHwid,
    string? Nonce = null
);

// Admin API DTOs
public sealed record AdminLoginRequest(string? Username, string? Password);
public sealed record CreateUserRequest(string? Username, string? Password, string? Role, int DurationDays, bool HwidLock, string? Note, string? Hwid = null, long? AppId = null);
public sealed record UpdateUserRequest(string? Password, string? Role, long? ExpiresAt, int? AddDays, bool? MakeLifetime, bool? HwidLock, bool? Banned, string? BanReason, string? Note, string? Hwid = null);
public sealed record GenerateKeysRequest(int Count, string? Prefix, string? Role, int DurationDays, bool HwidLock, string? Note, string? Hwid = null, long? AppId = null);
public sealed record CreateHwidRequest(string? Hwid, string? Role, int DurationDays, string? Note, long? AppId = null);
public sealed record CreateAppRequest(string? AppName, string? Version, string? DiscordWebhook = null);
public sealed record UpdateAppRequest(string? AppName, string? Version, bool? MaintenanceMode, string? MaintenanceMessage, string? DiscordWebhook);
public sealed record CreateResellerRequest(string? Username, string? Password, long AppId, string? Note);
public sealed record UpdateResellerRequest(string? Password, long? AppId, bool? Banned, string? Note);
public sealed record UpdateHwidRequest(string? Hwid, string? Role, long? ExpiresAt, int? AddDays, bool? MakeLifetime, bool? Banned, string? BanReason, string? Note, bool? ResetProof = null, bool? ShadowBanned = null, bool? ResetDevice = null);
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
