using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using ElysiumXAuth.Data;
using ElysiumXAuth.Models;
using ElysiumXAuth.Services;
using Microsoft.AspNetCore.HttpOverrides;

string contentRoot = Directory.Exists(Path.Combine(Directory.GetCurrentDirectory(), "wwwroot"))
    ? Directory.GetCurrentDirectory()
    : AppContext.BaseDirectory;

LoadDotEnv(contentRoot);

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = contentRoot
});

string port = Environment.GetEnvironmentVariable("PORT") ?? "5050";
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

builder.Services.ConfigureHttpJsonOptions(opts =>
{
    opts.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    opts.SerializerOptions.PropertyNameCaseInsensitive = true;
});

builder.Services.AddSingleton<AuthRepository>();
builder.Services.AddSingleton<WebhookService>();

var app = builder.Build();

app.UseForwardedHeaders(new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto
});

var repo = app.Services.GetRequiredService<AuthRepository>();
var webhook = app.Services.GetRequiredService<WebhookService>();
repo.Initialize();
byte[] payloadMasterKey = LoadPayloadMasterKey();
using ECDsa serverSigningKey = LoadServerSigningKey();
var rateLimits = new ConcurrentDictionary<string, (int count, long windowStart)>(StringComparer.Ordinal);
var seenNonces = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
var hwidRecentSubnets = new ConcurrentDictionary<string, List<(string subnet, long ts)>>(StringComparer.OrdinalIgnoreCase);
const long SessionTtlSeconds = 300;
const string CurrentBuildId = "2026.12.28-L2";
const string CurrentManifestKeyId = "m-2026-12-28";

app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api/v1"))
    {
        string ip = GetClientIp(ctx);
        bool isAudit = ctx.Request.Path.StartsWithSegments("/api/v1/audit");
        string bucket = isAudit ? $"{ip}|audit" : ip;
        int maxPerMin = isAudit ? 240 : 40;
        long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var entry = rateLimits.AddOrUpdate(
            bucket,
            _ => (1, nowSec),
            (_, cur) => (nowSec - cur.windowStart >= 60) ? (1, nowSec) : (cur.count + 1, cur.windowStart));
        if (entry.count > maxPerMin)
        {
            ctx.Response.StatusCode = 429;
            await ctx.Response.WriteAsJsonAsync(new { success = false, message = "Too many requests. Please wait a minute." });
            return;
        }
    }
    await next();
});

// Background writer channel so audit logs & non-critical login timestamp updates never block auth responses.
var bgWriteQueue = Channel.CreateUnbounded<Action>(new UnboundedChannelOptions { SingleReader = true });
_ = Task.Run(async () =>
{
    await foreach (var work in bgWriteQueue.Reader.ReadAllAsync())
    {
        try { work(); } catch { }
    }
});

app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
        ctx.Context.Response.Headers.Pragma = "no-cache";
        ctx.Context.Response.Headers.Expires = "0";
    }
});

// Health check for Render
app.MapGet("/health", () => Results.Ok(new
{
    status = "ok",
    provider = repo.ProviderName,
    utc = DateTimeOffset.UtcNow.ToString("o")
}));

// ---------------------------------------------------------------------------
// Public Client API (/api/v1/*)
// ---------------------------------------------------------------------------

app.MapPost("/api/v1/challenge", (HttpContext ctx) =>
{
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    string ch = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
    repo.CreateChallenge(ch, now + 60);
    string sig = Convert.ToBase64String(serverSigningKey.SignData(
        Encoding.UTF8.GetBytes($"ElysiumX-Challenge-v2|{ch}|{now}"),
        HashAlgorithmName.SHA256));
    return Results.Ok(new { success = true, challenge = ch, serverTime = now, sig });
});

app.MapPost("/api/v1/init", (ClientInitRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string hwid = (req.Hwid ?? "").Trim();
    var check = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!check.Ok)
        return Results.Ok(SignSimpleFailure("init", check.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("init", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    string ip = GetClientIp(ctx);
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidCheck = EvaluateHwidAccess(hwid, settings, now);

    if (settings.HwidStartupEnforce && !hwidCheck.Ok)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("init", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("init", hwidCheck.Error, hwid, false, false, true, !string.IsNullOrWhiteSpace(hwid), req.Nonce, selfDelete: true));
    }

    if (hwidCheck.Blocked)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("init", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("init", hwidCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    if (hwidCheck.Ok && hwidCheck.Entry is not null)
    {
        var entry = hwidCheck.Entry;
        string hwProof = (req.HwProof ?? "").Trim();
        var proofCheck = ValidateHwProofAndIp(entry, hwid, hwProof, string.IsNullOrWhiteSpace(entry.Note) ? hwid : entry.Note, ip, now);
        if (!proofCheck.Ok)
        {
            BlockRejectedHwid(hwid, proofCheck.Error, hwid, ip);
            LogAndNotify("init", hwid, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
            return Results.Ok(SignSimpleFailure("init", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
        }

        var devCheck = VerifyOrBindDeviceKey(hwid, hwProof, req.DevicePub, req.DeviceChallenge, req.DeviceSig, req.DeviceAssurance, req.Nonce);
        if (!devCheck.Ok)
        {
            BlockRejectedHwid(hwid, devCheck.Error, hwid, ip);
            LogAndNotify("init", hwid, false, devCheck.Error, ip, hwid, settings.DiscordWebhook);
            return Results.Ok(SignSimpleFailure("init", devCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
        }

        bgWriteQueue.Writer.TryWrite(() => repo.RecordHwidLogin(entry.Id, ip));
        bool isAdmin = entry.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
        string expiryText = FormatExpiryText(entry.ExpiresAt);
        string displayUser = string.IsNullOrWhiteSpace(entry.Note) ? entry.Hwid : entry.Note;
        return Results.Ok(BuildSignedAuthSuccess("init", settings, hwid, hwProof, displayUser, entry.Role, isAdmin, expiryText, entry.ExpiresAt ?? 0, req.ClientPub, req.Nonce, now, ip, "Initialized.", shadowBan: entry.ShadowBanned));
    }

    string initSig = SignClientResponseEcdsa(serverSigningKey, "init", true, false, false, hwid, (req.HwProof ?? "").Trim(), false, "N/A", "", "", now, 0, "", "", req.Nonce);
    return Results.Ok(new
    {
        success = true,
        message = "Initialized.",
        appName = settings.AppName,
        version = settings.Version,
        hwidAppended = false,
        hwidAuthorized = false,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        issuedAt = now,
        expiresAt = 0L,
        sig = initSig
    });
});

app.MapPost("/api/v1/hwid", (ClientHwidRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("hwid", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("hwid", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidCheck = EvaluateHwidAccess(hwid, settings, now);
    if (!hwidCheck.Ok || hwidCheck.Entry is null)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("hwid", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("hwid", hwidCheck.Error, hwid, false, false, true, !string.IsNullOrWhiteSpace(hwid), req.Nonce, selfDelete: true));
    }

    var entry = hwidCheck.Entry;
    string hwProof = (req.HwProof ?? "").Trim();
    string displayName = string.IsNullOrWhiteSpace(entry.Note) ? entry.Hwid : entry.Note;
    var proofCheck = ValidateHwProofAndIp(entry, hwid, hwProof, displayName, ip, now);
    if (!proofCheck.Ok)
    {
        BlockRejectedHwid(hwid, proofCheck.Error, displayName, ip);
        LogAndNotify("hwid", displayName, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("hwid", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var devCheck = VerifyOrBindDeviceKey(hwid, hwProof, req.DevicePub, req.DeviceChallenge, req.DeviceSig, req.DeviceAssurance, req.Nonce);
    if (!devCheck.Ok)
    {
        BlockRejectedHwid(hwid, devCheck.Error, displayName, ip);
        LogAndNotify("hwid", displayName, false, devCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("hwid", devCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    bgWriteQueue.Writer.TryWrite(() => repo.RecordHwidLogin(entry.Id, ip));
    bool isAdmin = entry.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(entry.ExpiresAt);
    LogAndNotify("hwid", displayName, true, $"HWID authenticated ({entry.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    return Results.Ok(BuildSignedAuthSuccess("hwid", settings, hwid, hwProof, displayName, entry.Role, isAdmin, expiryText, entry.ExpiresAt ?? 0, req.ClientPub, req.Nonce, now, ip, "HWID authenticated.", shadowBan: entry.ShadowBanned));
});

app.MapPost("/api/v1/login", (ClientLoginRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string username = (req.Username ?? "").Trim();
    string password = req.Password ?? "";
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("login", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("login", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    if (string.IsNullOrWhiteSpace(hwid))
    {
        LogAndNotify("login", username, false, "HWID missing.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", "Hardware ID is required.", hwid, false, false, true, false, req.Nonce, selfDelete: true));
    }

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok || hwidPolicy.Entry is null)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, username, ip);
        LogAndNotify("login", username, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", hwidPolicy.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    string hwProof = (req.HwProof ?? "").Trim();
    var proofCheck = ValidateHwProofAndIp(hwidPolicy.Entry, hwid, hwProof, username, ip, now);
    if (!proofCheck.Ok)
    {
        BlockRejectedHwid(hwid, proofCheck.Error, username, ip);
        LogAndNotify("login", username, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var devCheck = VerifyOrBindDeviceKey(hwid, hwProof, req.DevicePub, req.DeviceChallenge, req.DeviceSig, req.DeviceAssurance, req.Nonce);
    if (!devCheck.Ok)
    {
        BlockRejectedHwid(hwid, devCheck.Error, username, ip);
        LogAndNotify("login", username, false, devCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", devCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        return Results.Ok(SignSimpleFailure("login", "Username and password are required.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));

    var user = repo.GetUserByUsername(username);
    if (user is null || !SecurityHelper.VerifyPassword(password, user.PasswordHash))
    {
        LogAndNotify("login", username, false, "Invalid username or password.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", "Invalid username or password.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (user.Banned)
    {
        string msg = string.IsNullOrWhiteSpace(user.BanReason) ? "Account is banned." : $"Banned: {user.BanReason}";
        LogAndNotify("login", username, false, msg, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", msg, hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (user.ExpiresAt.HasValue && user.ExpiresAt.Value <= now)
    {
        LogAndNotify("login", username, false, "Subscription expired.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", "Subscription expired. Contact admin to renew.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (user.HwidLock && !string.IsNullOrWhiteSpace(user.Hwid) && !string.Equals(user.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"HWID mismatch for user '{username}'", username, ip);
        LogAndNotify("login", username, false, "HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("login", "HWID mismatch. Your HWID has been blocked; unblock via website.", hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    bool needsSyncBind = user.HwidLock && string.IsNullOrWhiteSpace(user.Hwid) && !string.IsNullOrWhiteSpace(hwid);
    string boundHwid = user.HwidLock ? hwid : "";
    if (needsSyncBind)
        repo.RecordUserLogin(user.Id, boundHwid, ip);
    else
        bgWriteQueue.Writer.TryWrite(() => repo.RecordUserLogin(user.Id, boundHwid, ip));
    bool isAdmin = user.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(user.ExpiresAt);
    LogAndNotify("login", user.Username, true, $"Logged in ({user.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    return Results.Ok(BuildSignedAuthSuccess("login", settings, hwid, hwProof, user.Username, user.Role, isAdmin, expiryText, user.ExpiresAt ?? 0, req.ClientPub, req.Nonce, now, ip, "Authenticated.", shadowBan: hwidPolicy.Entry.ShadowBanned));
});

app.MapPost("/api/v1/license", (ClientLicenseRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string keyVal = (req.Key ?? "").Trim();
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("license", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("license", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    if (string.IsNullOrWhiteSpace(hwid))
        return Results.Ok(SignSimpleFailure("license", "Hardware ID is required.", hwid, false, false, true, false, req.Nonce, selfDelete: true));

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok || hwidPolicy.Entry is null)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, keyVal, ip);
        LogAndNotify("license", keyVal, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", hwidPolicy.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    string hwProof = (req.HwProof ?? "").Trim();
    var proofCheck = ValidateHwProofAndIp(hwidPolicy.Entry, hwid, hwProof, keyVal, ip, now);
    if (!proofCheck.Ok)
    {
        BlockRejectedHwid(hwid, proofCheck.Error, keyVal, ip);
        LogAndNotify("license", keyVal, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var devCheck = VerifyOrBindDeviceKey(hwid, hwProof, req.DevicePub, req.DeviceChallenge, req.DeviceSig, req.DeviceAssurance, req.Nonce);
    if (!devCheck.Ok)
    {
        BlockRejectedHwid(hwid, devCheck.Error, keyVal, ip);
        LogAndNotify("license", keyVal, false, devCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", devCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    if (string.IsNullOrWhiteSpace(keyVal))
        return Results.Ok(SignSimpleFailure("license", "License key is required.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));

    var key = repo.GetKeyByValue(keyVal);
    if (key is null)
    {
        LogAndNotify("license", keyVal, false, "Invalid license key.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", "Invalid license key.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (key.Banned)
    {
        LogAndNotify("license", key.Key, false, "License key is banned.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", "License key is banned.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    long? expiresAt = key.ExpiresAt;
    if (!key.Used)
    {
        expiresAt = key.DurationDays <= 0 ? null : now + (long)key.DurationDays * 86400L;
    }
    else if (expiresAt.HasValue && expiresAt.Value <= now)
    {
        LogAndNotify("license", key.Key, false, "License key expired.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", "License key expired.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (key.HwidLock && !string.IsNullOrWhiteSpace(key.Hwid) && !string.Equals(key.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"License HWID mismatch for '{key.Key}'", key.Key, ip);
        LogAndNotify("license", key.Key, false, "License HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("license", "License is locked to another PC. Your HWID has been blocked; unblock via website.", hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    bool needsSyncActivation = !key.Used || (key.HwidLock && string.IsNullOrWhiteSpace(key.Hwid) && !string.IsNullOrWhiteSpace(hwid));
    string boundKeyHwid = key.HwidLock ? hwid : "";
    if (needsSyncActivation)
        repo.ActivateLicenseKey(key.Id, "LicenseKey", boundKeyHwid, expiresAt);
    else
        bgWriteQueue.Writer.TryWrite(() => repo.ActivateLicenseKey(key.Id, "LicenseKey", boundKeyHwid, expiresAt));
    bool isAdmin = key.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(expiresAt);
    LogAndNotify("license", key.Key, true, $"License authenticated ({key.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    return Results.Ok(BuildSignedAuthSuccess("license", settings, hwid, hwProof, key.Key, key.Role, isAdmin, expiryText, expiresAt ?? 0, req.ClientPub, req.Nonce, now, ip, "License authenticated.", shadowBan: hwidPolicy.Entry.ShadowBanned));
});

app.MapPost("/api/v1/register", (ClientRegisterRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string username = (req.Username ?? "").Trim();
    string password = req.Password ?? "";
    string keyVal = (req.Key ?? "").Trim();
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("register", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("register", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));
    if (string.IsNullOrWhiteSpace(hwid))
        return Results.Ok(SignSimpleFailure("register", "Hardware ID is required.", hwid, false, false, true, false, req.Nonce, selfDelete: true));

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok || hwidPolicy.Entry is null)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, username, ip);
        LogAndNotify("register", username, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("register", hwidPolicy.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    string hwProof = (req.HwProof ?? "").Trim();
    var proofCheck = ValidateHwProofAndIp(hwidPolicy.Entry, hwid, hwProof, username, ip, now);
    if (!proofCheck.Ok)
    {
        BlockRejectedHwid(hwid, proofCheck.Error, username, ip);
        LogAndNotify("register", username, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("register", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var devCheck = VerifyOrBindDeviceKey(hwid, hwProof, req.DevicePub, req.DeviceChallenge, req.DeviceSig, req.DeviceAssurance, req.Nonce);
    if (!devCheck.Ok)
    {
        BlockRejectedHwid(hwid, devCheck.Error, username, ip);
        LogAndNotify("register", username, false, devCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("register", devCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    if (string.IsNullOrWhiteSpace(username) || username.Length < 3)
        return Results.Ok(SignSimpleFailure("register", "Username must be at least 3 characters.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    if (string.IsNullOrWhiteSpace(password) || password.Length < 4)
        return Results.Ok(SignSimpleFailure("register", "Password must be at least 4 characters.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    if (string.IsNullOrWhiteSpace(keyVal))
        return Results.Ok(SignSimpleFailure("register", "License key is required.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));

    if (repo.GetUserByUsername(username) is not null)
        return Results.Ok(SignSimpleFailure("register", "Username already exists.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));

    var key = repo.GetKeyByValue(keyVal);
    if (key is null || key.Banned || key.Used)
    {
        LogAndNotify("register", username, false, "Invalid or already used license key.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("register", "Invalid or already used license key.", hwid, hwidPolicy.Appended, false, false, false, req.Nonce));
    }

    if (key.HwidLock && !string.IsNullOrWhiteSpace(key.Hwid) &&
        !string.Equals(key.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"Pre-bound key HWID mismatch for '{key.Key}'", username, ip);
        LogAndNotify("register", username, false, "Pre-bound key HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("register", "License key is restricted to another HWID.", hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var user = repo.CreateUser(username, password, key.Role, key.DurationDays, key.HwidLock, $"Registered via {key.Key}");
    if (user.HwidLock && !string.IsNullOrWhiteSpace(hwid))
        repo.RecordUserLogin(user.Id, hwid, ip);
    repo.ActivateLicenseKey(key.Id, user.Username, key.HwidLock ? hwid : "", user.ExpiresAt);

    bool isAdmin = user.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(user.ExpiresAt);
    LogAndNotify("register", user.Username, true, $"Registered with key {key.Key} ({user.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    return Results.Ok(BuildSignedAuthSuccess("register", settings, hwid, hwProof, user.Username, user.Role, isAdmin, expiryText, user.ExpiresAt ?? 0, req.ClientPub, req.Nonce, now, ip, "Account registered and activated.", shadowBan: hwidPolicy.Entry.ShadowBanned));
});

app.MapPost("/api/v1/heartbeat", (ClientHeartbeatRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    string sid = (req.SessionId ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("heartbeat", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("heartbeat", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var sess = repo.GetSession(sid);
    if (sess is null || sess.Revoked || sess.ExpiresAt <= now)
    {
        return Results.Ok(SignSimpleFailure("heartbeat", "Session expired or revoked. Sign in again.", hwid, false, false, false, false, req.Nonce));
    }

    string hwProof = (req.HwProof ?? "").Trim();
    if (!string.Equals(sess.Hwid, hwid, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrEmpty(sess.HwProof) && !string.Equals(sess.HwProof, hwProof, StringComparison.OrdinalIgnoreCase)))
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, "Session HWID/hardware proof mismatch", sess.Subject, ip);
        LogAndNotify("heartbeat", sess.Subject, false, "Session HWID/proof hijack blocked.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("heartbeat", "Session hardware mismatch.", hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok || hwidPolicy.Entry is null)
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, hwidPolicy.Error, sess.Subject, ip);
        LogAndNotify("heartbeat", sess.Subject, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("heartbeat", hwidPolicy.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var proofCheck = ValidateHwProofAndIp(hwidPolicy.Entry, hwid, hwProof, sess.Subject, ip, now);
    if (!proofCheck.Ok)
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, proofCheck.Error, sess.Subject, ip);
        LogAndNotify("heartbeat", sess.Subject, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("heartbeat", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    long newExp = now + SessionTtlSeconds;
    repo.RefreshSession(sid, now, newExp, ip);
    bool isAdmin = sess.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    return Results.Ok(BuildSignedAuthSuccess("heartbeat", settings, hwid, hwProof, sess.Subject, sess.Role, isAdmin, "Active", newExp, req.ClientPub, req.Nonce, now, ip, "Session refreshed.", existingSessionId: sid, shadowBan: hwidPolicy.Entry.ShadowBanned));
});

app.MapPost("/api/v1/manifest", (ClientManifestRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    string hwProof = (req.HwProof ?? "").Trim();
    string sid = (req.SessionId ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, null, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(new { success = false, message = appCheck.Error });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid nonce." });

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var sess = repo.GetSession(sid);
    if (sess is null || sess.Revoked || sess.ExpiresAt <= now)
        return Results.Ok(new { success = false, message = "Session expired." });

    if (!string.Equals(sess.Hwid, hwid, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrEmpty(sess.HwProof) && !string.Equals(sess.HwProof, hwProof, StringComparison.OrdinalIgnoreCase)))
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, "Manifest HWID/proof mismatch", sess.Subject, ip);
        return Results.Ok(new { success = false, selfDelete = true });
    }

    bool isAdmin = sess.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    var manifestObj = new
    {
        v = 2,
        keyId = CurrentManifestKeyId,
        issuedAt = now,
        notAfter = now + 86400,
        buildId = CurrentBuildId,
        minClient = settings.Version,
        maxClient = settings.Version,
        heartbeatSec = 90,
        features = new { safe = true, priv = isAdmin },
        nonce = req.Nonce ?? ""
    };
    string manifestJson = JsonSerializer.Serialize(manifestObj);
    string manifestHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(manifestJson))).ToLowerInvariant();
    repo.UpdateSessionManifestHash(sid, manifestHash);

    string sig = Convert.ToBase64String(serverSigningKey.SignData(
        Encoding.UTF8.GetBytes(manifestJson),
        HashAlgorithmName.SHA256));

    ctx.Response.Headers["X-Elysium-Sig-KeyId"] = CurrentManifestKeyId;
    ctx.Response.Headers["X-Elysium-Sig"] = sig;
    return Results.Ok(new
    {
        success = true,
        keyId = CurrentManifestKeyId,
        manifestHash,
        manifestJson,
        sig
    });
});

app.MapPost("/api/v1/telemetry", (ClientTelemetryRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    string sid = (req.SessionId ?? "").Trim();
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false });

    string hwidHash = string.IsNullOrWhiteSpace(hwid)
        ? "none"
        : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{hwid}|{settings.TokenSecret}"))).ToLowerInvariant();
    string cleanReason = string.IsNullOrWhiteSpace(req.Reason) ? "unknown" : req.Reason.Trim();
    if (cleanReason.Length > 48) cleanReason = cleanReason[..48];

    bgWriteQueue.Writer.TryWrite(() => repo.AddTamperEvent(hwidHash, sid, cleanReason, req.DetailCode, ip));
    return Results.Ok(new { success = true });
});

app.MapPost("/api/v1/payload", (ClientPayloadRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    string sid = (req.SessionId ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(SignSimpleFailure("payload", appCheck.Error, hwid, false, false, false, false, req.Nonce));
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(SignSimpleFailure("payload", "Invalid or replayed request nonce.", hwid, false, false, false, false, req.Nonce));

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var sess = repo.GetSession(sid);
    if (sess is null || sess.Revoked || sess.ExpiresAt <= now)
        return Results.Ok(SignSimpleFailure("payload", "Session expired or revoked. Sign in again.", hwid, false, false, false, false, req.Nonce));

    string hwProof = (req.HwProof ?? "").Trim();
    if (!string.Equals(sess.Hwid, hwid, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrEmpty(sess.HwProof) && !string.Equals(sess.HwProof, hwProof, StringComparison.OrdinalIgnoreCase)))
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, "Payload fetch HWID/proof hijack attempt", sess.Subject, ip);
        LogAndNotify("payload", sess.Subject, false, "Payload hijack blocked.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("payload", "Session hardware mismatch.", hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok || hwidPolicy.Entry is null)
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, hwidPolicy.Error, sess.Subject, ip);
        LogAndNotify("payload", sess.Subject, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("payload", hwidPolicy.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    var proofCheck = ValidateHwProofAndIp(hwidPolicy.Entry, hwid, hwProof, sess.Subject, ip, now);
    if (!proofCheck.Ok)
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, proofCheck.Error, sess.Subject, ip);
        LogAndNotify("payload", sess.Subject, false, proofCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(SignSimpleFailure("payload", proofCheck.Error, hwid, false, false, true, true, req.Nonce, selfDelete: true));
    }

    if (req.SlotId < 0 || req.SlotId > 5)
        return Results.Ok(SignSimpleFailure("payload", "Invalid module slot requested.", hwid, true, false, false, false, req.Nonce));

    string gzPath = Path.Combine(contentRoot, "Payloads", $"slot_{req.SlotId}.bin.gz");
    if (!File.Exists(gzPath))
        return Results.Ok(SignSimpleFailure("payload", "Server module unavailable.", hwid, true, false, false, false, req.Nonce));

    byte[]? plainBytes = null;
    byte[]? shared = null;
    byte[]? aesKey = null;
    try
    {
        using (var fs = File.OpenRead(gzPath))
        using (var gz = new GZipStream(fs, CompressionMode.Decompress))
        using (var ms = new MemoryStream())
        {
            gz.CopyTo(ms);
            byte[] rawElf = ms.ToArray();

            if (hwidPolicy.Entry.ShadowBanned)
            {
                // Layer H Shadow-Ban: return same-size random decoy bytes so decryption fails silently
                plainBytes = RandomNumberGenerator.GetBytes(rawElf.Length);
            }
            else
            {
                // Layer I: Append 36-byte traceable ELF watermark [EXWM(4) + 32B canary] outside PT_LOAD
                byte[] canary = RandomNumberGenerator.GetBytes(32);
                plainBytes = new byte[rawElf.Length + 36];
                Buffer.BlockCopy(rawElf, 0, plainBytes, 0, rawElf.Length);
                plainBytes[rawElf.Length] = (byte)'E';
                plainBytes[rawElf.Length + 1] = (byte)'X';
                plainBytes[rawElf.Length + 2] = (byte)'W';
                plainBytes[rawElf.Length + 3] = (byte)'M';
                Buffer.BlockCopy(canary, 0, plainBytes, rawElf.Length + 4, 32);

                string wmSha = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
                string canaryHex = Convert.ToHexString(canary).ToLowerInvariant();
                bgWriteQueue.Writer.TryWrite(() => repo.AddWatermark(req.SlotId, sess.Subject, hwid, sid, canaryHex, wmSha));
            }
            CryptographicOperations.ZeroMemory(rawElf);
        }

        if (string.IsNullOrWhiteSpace(req.ClientPub))
            return Results.Ok(SignSimpleFailure("payload", "Missing client ECDH key.", hwid, true, false, false, false, req.Nonce));

        using var clientEcdh = ECDiffieHellman.Create();
        clientEcdh.ImportSubjectPublicKeyInfo(Convert.FromBase64String(req.ClientPub.Trim()), out _);

        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string serverPubB64 = Convert.ToBase64String(serverEcdh.ExportSubjectPublicKeyInfo());

        string mh = (req.ManifestHash ?? sess.ManifestHash ?? "").Trim();
        shared = serverEcdh.DeriveKeyFromHash(clientEcdh.PublicKey, HashAlgorithmName.SHA256);
        aesKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            shared,
            32,
            Encoding.UTF8.GetBytes($"{sid}|{req.Nonce ?? ""}"),
            Encoding.UTF8.GetBytes($"ElysiumX-Payload-v2|{req.SlotId}|{mh}"));

        byte[] gcmNonce = RandomNumberGenerator.GetBytes(12);
        byte[] ct = new byte[plainBytes.Length];
        byte[] tag = new byte[16];
        byte[] aad = Encoding.UTF8.GetBytes($"payload|{req.SlotId}|{hwid}|{sid}|{req.Nonce ?? ""}");

        using (var aesGcm = new AesGcm(aesKey, 16))
            aesGcm.Encrypt(gcmNonce, plainBytes, ct, tag, aad);

        byte[] outBlob = new byte[12 + ct.Length + 16];
        Buffer.BlockCopy(gcmNonce, 0, outBlob, 0, 12);
        Buffer.BlockCopy(ct, 0, outBlob, 12, ct.Length);
        Buffer.BlockCopy(tag, 0, outBlob, 12 + ct.Length, 16);

        string plainSha256 = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
        string dataB64 = Convert.ToBase64String(outBlob);
        string canonical = $"ElysiumX-PayloadSig-v2|{req.SlotId}|{plainSha256}|{hwid}|{sid}|{serverPubB64}|{req.Nonce ?? ""}";
        string sig = Convert.ToBase64String(serverSigningKey.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256));

        return Results.Ok(new
        {
            success = true,
            slotId = req.SlotId,
            sessionId = sid,
            plainSha256,
            serverPub = serverPubB64,
            data = dataB64,
            sig
        });
    }
    catch
    {
        return Results.Ok(SignSimpleFailure("payload", "Failed to deliver protected module.", hwid, true, false, false, false, req.Nonce));
    }
    finally
    {
        if (plainBytes != null) CryptographicOperations.ZeroMemory(plainBytes);
        if (shared != null) CryptographicOperations.ZeroMemory(shared);
        if (aesKey != null) CryptographicOperations.ZeroMemory(aesKey);
    }
});

app.MapPost("/api/v1/audit", async (ClientAuditRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    string hwProof = (req.HwProof ?? "").Trim();
    string sid = (req.SessionId ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, null, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(new { success = false, message = appCheck.Error });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid nonce." });

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var sess = repo.GetSession(sid);
    if (sess is null || sess.Revoked || sess.ExpiresAt <= now)
        return Results.Ok(new { success = false, sessionInvalid = true });

    if (!string.Equals(sess.Hwid, hwid, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrEmpty(sess.HwProof) && !string.Equals(sess.HwProof, hwProof, StringComparison.OrdinalIgnoreCase)))
    {
        repo.RevokeSession(sid);
        BlockRejectedHwid(hwid, "Audit relay HWID/proof mismatch", sess.Subject, ip);
        return Results.Ok(new { success = false, sessionInvalid = true, selfDelete = true });
    }

    string type = (req.AuditType ?? "").Trim().ToLowerInvariant();
    if (type == "login")
    {
        webhook.WakeBot();
        bool isAdmin = sess.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
        webhook.ForwardDiscordEmbed(settings.DiscordWebhook, new
        {
            username = "ElysiumX | Accesslog",
            embeds = new[]
            {
                new
                {
                    title = "ElysiumX Login",
                    description = string.Join("\n", new[]
                    {
                        $"**Subject** · `{(string.IsNullOrWhiteSpace(sess.Subject) ? "N/A" : sess.Subject)}`",
                        $"**Plan** · `{(req.AuthType ?? sess.Role)}` · **Expiry** · `{(req.Expiry ?? "N/A")}`",
                        $"**Device** · `{(req.PcName ?? "N/A")}` (`{(req.DeviceUser ?? "N/A")}`) · **IP** · `{ip}`",
                        $"**HWID** · `{hwid}`"
                    }),
                    color = isAdmin ? 0xEF4444 : 0x2563EB,
                    footer = new { text = "ElysiumX | Server Audit" },
                    timestamp = DateTimeOffset.UtcNow.ToString("o")
                }
            }
        });
        return Results.Ok(new { success = true, kick = false, kickReason = "" });
    }

    if (type == "match-heartbeat")
    {
        var (kick, kickReason) = await webhook.ForwardMatchHeartbeatAsync(new
        {
            sessionId = sid,
            ign = req.Ign ?? "",
            uid = req.Uid ?? 0,
            game = req.Game ?? "",
            arch = req.Arch ?? "",
            matchId = req.MatchId ?? "",
            teamId = req.TeamId ?? 0,
            matchMode = req.MatchMode ?? "Unknown",
            roster = req.Roster ?? Array.Empty<string>(),
            pcName = req.PcName ?? "",
            username = string.IsNullOrWhiteSpace(sess.Subject) ? (req.DeviceUser ?? "") : sess.Subject,
            hwid
        });
        string auditSig = Convert.ToBase64String(serverSigningKey.SignData(
            Encoding.UTF8.GetBytes($"ElysiumX-AuditSig-v2|{(kick ? 1 : 0)}|{kickReason}|{hwid}|{sid}|{req.Nonce ?? ""}"),
            HashAlgorithmName.SHA256));
        return Results.Ok(new { success = true, kick, kickReason, sig = auditSig });
    }

    if (type == "match-vs" && !string.IsNullOrWhiteSpace(req.Ign) && !string.IsNullOrWhiteSpace(req.OpponentIgn))
    {
        webhook.ForwardDiscordEmbed(settings.DiscordWebhook, new
        {
            username = "ElysiumX",
            embeds = new[]
            {
                new
                {
                    title = "Same-EXE Match Encounter",
                    description = string.Join("\n", new[]
                    {
                        $"**Players** · `{req.Ign}` vs `{req.OpponentIgn}`",
                        $"**Game** · `{(req.Game ?? "Unknown")}`",
                        $"**Operators** · `{sess.Subject}` (`{req.PcName ?? "N/A"}`) vs `{req.OpponentUser ?? "N/A"}` (`{req.OpponentPc ?? "N/A"}`)",
                        $"**HWID P1** · `{hwid}`",
                        $"**HWID P2** · `{req.OpponentHwid ?? "N/A"}`"
                    }),
                    color = 0x2563EB,
                    footer = new { text = "ElysiumX • Server Match Logger" },
                    timestamp = DateTimeOffset.UtcNow.ToString("o")
                }
            }
        });
        return Results.Ok(new { success = true });
    }

    return Results.Ok(new { success = false });
});

// ---------------------------------------------------------------------------
// Admin Auth & Dashboard API (/api/admin/*)
// ---------------------------------------------------------------------------

app.MapPost("/api/admin/login", (AdminLoginRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string user = (req.Username ?? "").Trim();
    string pass = req.Password ?? "";

    if (!string.Equals(user, settings.AdminUsername, StringComparison.OrdinalIgnoreCase) ||
        !SecurityHelper.VerifyPassword(pass, settings.AdminPasswordHash))
    {
        return Results.Unauthorized();
    }

    string token = SecurityHelper.CreateAdminToken(settings.AdminUsername, settings.TokenSecret, TimeSpan.FromHours(24));
    ctx.Response.Cookies.Append("elysiumx_admin_token", token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Expires = DateTimeOffset.UtcNow.AddHours(24)
    });

    return Results.Ok(new { success = true, token, username = settings.AdminUsername });
});

app.MapPost("/api/admin/logout", (HttpContext ctx) =>
{
    ctx.Response.Cookies.Delete("elysiumx_admin_token");
    return Results.Ok(new { success = true });
});

app.MapGet("/api/admin/me", (HttpContext ctx) =>
{
    string? admin = RequireAdmin(ctx);
    if (admin is null) return Results.Unauthorized();
    return Results.Ok(new { username = admin, provider = repo.ProviderName });
});

app.MapGet("/api/admin/overview", (HttpContext ctx) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var stats = repo.GetStats();
    var settings = repo.GetSettings();
    var logs = repo.GetLogs(15);
    return Results.Ok(new
    {
        stats,
        provider = repo.ProviderName,
        app = new
        {
            settings.AppName,
            settings.OwnerId,
            settings.AppSecret,
            settings.Version,
            settings.MaintenanceMode,
            settings.MaintenanceMessage,
            settings.HwidLockDefault,
            settings.HwidWhitelistOnly,
            settings.HwidStartupEnforce,
            settings.AutoDeleteOnHwidFail,
            settings.DiscordWebhook,
            settings.AdminUsername
        },
        recentLogs = logs
    });
});

app.MapGet("/api/admin/users", (HttpContext ctx, string? search) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var users = repo.GetUsers(search).Select(u => new
    {
        u.Id,
        u.Username,
        u.Role,
        u.Hwid,
        u.HwidLock,
        u.ExpiresAt,
        ExpiryText = FormatExpiryText(u.ExpiresAt),
        u.Banned,
        u.BanReason,
        u.Note,
        u.LastLoginAt,
        u.LastIp,
        u.CreatedAt
    });
    return Results.Ok(users);
});

app.MapPost("/api/admin/users", (HttpContext ctx, CreateUserRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    string username = (req.Username ?? "").Trim();
    string password = req.Password ?? "";
    if (string.IsNullOrWhiteSpace(username) || username.Length < 2)
        return Results.BadRequest(new { message = "Username must be at least 2 characters." });
    if (string.IsNullOrWhiteSpace(password) || password.Length < 3)
        return Results.BadRequest(new { message = "Password must be at least 3 characters." });
    if (repo.GetUserByUsername(username) is not null)
        return Results.Conflict(new { message = "Username already exists." });

    var created = repo.CreateUser(username, password, req.Role ?? "client", req.DurationDays, req.HwidLock, req.Note ?? "", req.Hwid);
    return Results.Ok(new
    {
        created.Id,
        created.Username,
        created.Role,
        created.Hwid,
        created.HwidLock,
        created.ExpiresAt,
        ExpiryText = FormatExpiryText(created.ExpiresAt),
        created.Banned,
        created.BanReason,
        created.Note,
        created.CreatedAt
    });
});

app.MapPut("/api/admin/users/{id:long}", (HttpContext ctx, long id, UpdateUserRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var updated = repo.UpdateUser(id, req);
    if (updated is null) return Results.NotFound(new { message = "User not found." });
    return Results.Ok(new
    {
        updated.Id,
        updated.Username,
        updated.Role,
        updated.Hwid,
        updated.HwidLock,
        updated.ExpiresAt,
        ExpiryText = FormatExpiryText(updated.ExpiresAt),
        updated.Banned,
        updated.BanReason,
        updated.Note,
        updated.LastLoginAt,
        updated.LastIp,
        updated.CreatedAt
    });
});

app.MapPost("/api/admin/users/{id:long}/reset-hwid", (HttpContext ctx, long id) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.ResetUserHwid(id) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapDelete("/api/admin/users/{id:long}", (HttpContext ctx, long id) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.DeleteUser(id) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapGet("/api/admin/keys", (HttpContext ctx, string? search) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var keys = repo.GetKeys(search).Select(k => new
    {
        k.Id,
        k.Key,
        k.Role,
        k.DurationDays,
        DurationText = k.DurationDays <= 0 ? "Lifetime" : $"{k.DurationDays}d",
        k.Hwid,
        k.HwidLock,
        k.Used,
        k.UsedBy,
        k.UsedAt,
        k.ExpiresAt,
        ExpiryText = k.Used ? FormatExpiryText(k.ExpiresAt) : (k.DurationDays <= 0 ? "Lifetime" : $"{k.DurationDays} Days"),
        k.Banned,
        k.Note,
        k.CreatedAt
    });
    return Results.Ok(keys);
});

app.MapPost("/api/admin/keys/generate", (HttpContext ctx, GenerateKeysRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var keys = repo.GenerateKeys(req.Count <= 0 ? 1 : req.Count, req.Prefix ?? "ELYSIUM", req.Role ?? "client", req.DurationDays, req.HwidLock, req.Note ?? "", req.Hwid);
    return Results.Ok(keys);
});

app.MapPost("/api/admin/keys/{id:long}/reset-hwid", (HttpContext ctx, long id) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.ResetKeyHwid(id) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapPost("/api/admin/keys/{id:long}/ban", (HttpContext ctx, long id, bool banned) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.SetKeyBanned(id, banned) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapDelete("/api/admin/keys/{id:long}", (HttpContext ctx, long id) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.DeleteKey(id) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapGet("/api/admin/hwids", (HttpContext ctx, string? search) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var entries = repo.GetHwidEntries(search).Select(h => new
    {
        h.Id,
        h.Hwid,
        h.Role,
        h.ExpiresAt,
        ExpiryText = FormatExpiryText(h.ExpiresAt),
        h.Banned,
        h.BanReason,
        h.Note,
        h.LastLoginAt,
        h.LastIp,
        h.CreatedAt,
        h.ShadowBanned,
        HasProof = !string.IsNullOrEmpty(h.HwProof),
        DeviceAssurance = repo.GetDeviceByHwid(h.Hwid)?.Assurance ?? "unbound"
    });
    return Results.Ok(entries);
});

app.MapGet("/api/admin/tamper-events", (HttpContext ctx, int? limit) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return Results.Ok(repo.GetTamperEvents(limit ?? 150));
});

app.MapGet("/api/admin/watermarks", (HttpContext ctx, string? q) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return Results.Ok(repo.LookupWatermarks(q));
});

app.MapPost("/api/admin/hwids", (HttpContext ctx, CreateHwidRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    string hwid = (req.Hwid ?? "").Trim();
    if (string.IsNullOrWhiteSpace(hwid) || hwid.Length < 3)
        return Results.BadRequest(new { message = "HWID must be at least 3 characters." });
    if (repo.GetHwidEntryByValue(hwid) is not null)
        return Results.Conflict(new { message = "HWID already exists." });

    var created = repo.CreateHwidEntry(hwid, req.Role ?? "client", req.DurationDays, req.Note ?? "");
    return Results.Ok(new
    {
        created.Id,
        created.Hwid,
        created.Role,
        created.ExpiresAt,
        ExpiryText = FormatExpiryText(created.ExpiresAt),
        created.Banned,
        created.BanReason,
        created.Note,
        created.LastLoginAt,
        created.LastIp,
        created.CreatedAt
    });
});

app.MapPut("/api/admin/hwids/{id:long}", (HttpContext ctx, long id, UpdateHwidRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    if (!string.IsNullOrWhiteSpace(req.Hwid))
    {
        var dup = repo.GetHwidEntryByValue(req.Hwid);
        if (dup is not null && dup.Id != id)
            return Results.Conflict(new { message = "Another entry already uses that HWID." });
    }
    var updated = repo.UpdateHwidEntry(id, req);
    if (updated is null) return Results.NotFound(new { message = "HWID entry not found." });
    return Results.Ok(new
    {
        updated.Id,
        updated.Hwid,
        updated.Role,
        updated.ExpiresAt,
        ExpiryText = FormatExpiryText(updated.ExpiresAt),
        updated.Banned,
        updated.BanReason,
        updated.Note,
        updated.LastLoginAt,
        updated.LastIp,
        updated.CreatedAt
    });
});

app.MapDelete("/api/admin/hwids/{id:long}", (HttpContext ctx, long id) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return repo.DeleteHwidEntry(id) ? Results.Ok(new { success = true }) : Results.NotFound();
});

app.MapGet("/api/admin/blocked-hwids", (HttpContext ctx, string? search) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return Results.Ok(repo.GetBlockedHwids(search));
});

app.MapPost("/api/admin/blocked-hwids/{id:long}/unblock", (HttpContext ctx, long id, bool? append) =>
{
    string? admin = RequireAdmin(ctx);
    if (admin is null) return Results.Unauthorized();
    var unblocked = repo.UnblockHwid(id, append == true);
    if (unblocked is null) return Results.NotFound(new { message = "Blocked HWID record not found." });
    string actionMsg = append == true
        ? $"HWID unblocked & appended by {admin}"
        : $"HWID unblocked by {admin}";
    LogAndNotify("hwid-unblock", admin, true, actionMsg, GetClientIp(ctx), unblocked.Hwid, repo.GetSettings().DiscordWebhook);
    return Results.Ok(new { success = true, unblocked.Hwid });
});

app.MapPut("/api/admin/settings/hwid-policy", (HttpContext ctx, UpdateHwidPolicyRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    repo.UpdateHwidPolicy(req);
    return Results.Ok(new { success = true });
});

app.MapGet("/api/admin/logs", (HttpContext ctx, int? limit) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    return Results.Ok(repo.GetLogs(limit ?? 150));
});

app.MapDelete("/api/admin/logs", (HttpContext ctx) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    repo.ClearLogs();
    return Results.Ok(new { success = true });
});

app.MapPut("/api/admin/settings", (HttpContext ctx, UpdateSettingsRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    repo.UpdateSettings(req);
    return Results.Ok(new { success = true });
});

app.MapPost("/api/admin/settings/regenerate-secret", (HttpContext ctx) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    string secret = repo.RegenerateAppSecret();
    return Results.Ok(new { success = true, appSecret = secret });
});

app.MapPost("/api/admin/settings/password", (HttpContext ctx, ChangeAdminPasswordRequest req) =>
{
    if (RequireAdmin(ctx) is null) return Results.Unauthorized();
    var settings = repo.GetSettings();
    if (!SecurityHelper.VerifyPassword(req.CurrentPassword ?? "", settings.AdminPasswordHash))
        return Results.BadRequest(new { message = "Current password is incorrect." });

    string newUser = string.IsNullOrWhiteSpace(req.NewUsername) ? settings.AdminUsername : req.NewUsername.Trim();
    string? newHash = string.IsNullOrWhiteSpace(req.NewPassword) ? null : SecurityHelper.HashPassword(req.NewPassword);
    if (newHash is not null && req.NewPassword!.Length < 6)
        return Results.BadRequest(new { message = "New password must be at least 6 characters." });

    repo.UpdateAdminCredentials(newUser, newHash);
    return Results.Ok(new { success = true, username = newUser });
});

app.Map("/api/{**rest}", () => Results.NotFound(new { success = false, message = "API endpoint not found." }));
app.MapFallbackToFile("index.html");

app.Run();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

string? RequireAdmin(HttpContext ctx)
{
    var settings = repo.GetSettings();
    string? authHeader = ctx.Request.Headers.Authorization.FirstOrDefault();
    string? token = null;
    if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        token = authHeader["Bearer ".Length..].Trim();
    token ??= ctx.Request.Cookies["elysiumx_admin_token"];
    return SecurityHelper.ValidateAdminToken(token, settings.TokenSecret);
}

void LogAndNotify(string action, string user, bool success, string msg, string ip, string hwid, string webhookUrl)
{
    bgWriteQueue.Writer.TryWrite(() => repo.AddLog(user, action, success, msg, ip, hwid));
    webhook.SendLoginEvent(webhookUrl, success ? $"ElysiumX | Auth • {action.ToUpperInvariant()} Success" : $"ElysiumX | Auth • {action.ToUpperInvariant()} Failed", user, action, success, msg, ip, hwid);
}

bool ConsumeNonce(string? nonce)
{
    if (string.IsNullOrWhiteSpace(nonce) || nonce.Length < 16)
        return false;
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    if (seenNonces.Count > 10000)
    {
        foreach (var kv in seenNonces)
        {
            if (now - kv.Value > 300)
                seenNonces.TryRemove(kv.Key, out _);
        }
    }
    return seenNonces.TryAdd(nonce, now);
}

void BlockRejectedHwid(string hwid, string reason, string attemptedUser, string ip)
{
    if (string.IsNullOrWhiteSpace(hwid)) return;
    repo.BlockHwid(hwid, reason, attemptedUser, ip);
}

(bool Ok, string Error, bool SelfDelete, bool Appended, HwidEntry? Entry) VerifyLoginHwidPolicy(string hwid, AppSettings settings, long now)
{
    var wlCheck = EvaluateHwidAccess(hwid, settings, now);
    return (wlCheck.Ok, wlCheck.Error, wlCheck.SelfDelete || !wlCheck.Ok, wlCheck.Ok, wlCheck.Entry);
}

(bool Ok, string Error) ValidateHwProofAndIp(HwidEntry entry, string hwid, string hwProof, string subject, string ip, long now)
{
    if (string.IsNullOrWhiteSpace(hwProof) || hwProof.Length != 64)
        return (false, "Missing or invalid native hardware proof.");

    if (string.IsNullOrWhiteSpace(entry.HwProof))
    {
        repo.BindHwidProofIfEmpty(entry.Id, hwProof);
    }
    else if (!string.Equals(entry.HwProof, hwProof, StringComparison.OrdinalIgnoreCase))
    {
        return (false, "HWID impersonation / machine proof mismatch.");
    }

    // Multi-IP anomaly check: 3+ distinct /24 IP subnets using the exact same HWID within 5 minutes
    if (!string.IsNullOrWhiteSpace(ip) && ip != "unknown")
    {
        int lastDot = ip.LastIndexOf('.');
        string subnet = lastDot > 0 ? ip[..lastDot] : ip;
        var list = hwidRecentSubnets.GetOrAdd(hwid, _ => new List<(string, long)>());
        lock (list)
        {
            list.RemoveAll(x => now - x.ts > 300);
            if (!list.Any(x => x.subnet == subnet))
                list.Add((subnet, now));
            if (list.Count >= 3)
                return (false, "Suspicious multi-IP activity detected for HWID.");
        }
    }
    return (true, "");
}

(bool Ok, string Error) VerifyOrBindDeviceKey(
    string hwid, string hwProof, string? devicePubB64, string? challenge,
    string? deviceSigB64, uint deviceAssurance, string? nonce)
{
    if (string.IsNullOrWhiteSpace(devicePubB64) || string.IsNullOrWhiteSpace(challenge) || string.IsNullOrWhiteSpace(deviceSigB64))
        return (false, "Hardware TPM/device signature is required.");

    if (!repo.ConsumeChallenge(challenge))
        return (false, "Expired or replayed device challenge.");

    try
    {
        byte[] pubBlob = Convert.FromBase64String(devicePubB64.Trim());
        // BCRYPT_ECCPUBLIC_BLOB: [magic(4)][cbKey(4)][X(32)][Y(32)] = 72 bytes
        if (pubBlob.Length != 72) return (false, "Invalid device public key format.");
        int cbKey = BitConverter.ToInt32(pubBlob, 4);
        if (cbKey != 32) return (false, "Invalid device key size.");

        var ecp = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = pubBlob.AsSpan(8, 32).ToArray(),
                Y = pubBlob.AsSpan(40, 32).ToArray()
            }
        };
        using var deviceEc = ECDsa.Create(ecp);
        byte[] msgBytes = Encoding.UTF8.GetBytes($"{challenge.Trim()}|{hwid}|{hwProof}|{nonce ?? ""}");
        byte[] sigBytes = Convert.FromBase64String(deviceSigB64.Trim());
        if (!deviceEc.VerifyData(msgBytes, sigBytes, HashAlgorithmName.SHA256))
            return (false, "Device cryptographic challenge failed.");

        string cleanPub = devicePubB64.Trim();
        string assuranceLabel = deviceAssurance == 2 ? "tpm2" : "dpapi-soft";
        var existing = repo.GetDeviceByHwid(hwid);
        if (existing is null)
        {
            repo.BindDeviceKey(hwid, cleanPub, assuranceLabel);
        }
        else if (existing.Revoked)
        {
            return (false, "Bound device key has been revoked.");
        }
        else if (!string.Equals(existing.DevicePub, cleanPub, StringComparison.Ordinal))
        {
            return (false, "Device TPM key mismatch (copied to another PC).");
        }
        else
        {
            bgWriteQueue.Writer.TryWrite(() => repo.TouchDeviceLastSeen(existing.Id));
        }

        return (true, "");
    }
    catch
    {
        return (false, "Invalid device cryptographic signature.");
    }
}

(bool Ok, string Error, bool SelfDelete, HwidEntry? Entry, bool Blocked) EvaluateHwidAccess(string hwid, AppSettings settings, long now)
{
    if (string.IsNullOrWhiteSpace(hwid))
        return (false, "Hardware ID is required.", true, null, false);

    var blocked = repo.GetBlockedHwidByValue(hwid);
    if (blocked is not null)
        return (false, $"HWID is blocked ({blocked.Reason}). Unblock it only from the website.", true, null, true);

    var entry = repo.GetHwidEntryByValue(hwid);
    if (entry is null)
        return (false, "HWID is not appended/authorized.", true, null, false);

    if (entry.Banned)
    {
        string msg = string.IsNullOrWhiteSpace(entry.BanReason) ? "HWID is banned." : $"HWID banned: {entry.BanReason}";
        return (false, msg, true, entry, true);
    }

    if (entry.ExpiresAt.HasValue && entry.ExpiresAt.Value <= now)
        return (false, "HWID access expired. Contact admin to renew.", settings.AutoDeleteOnHwidFail, entry, false);

    return (true, "", false, entry, false);
}

static (bool Ok, string Error) ValidateApp(AppSettings settings, string? name, string? ownerId, string? secret, string? version)
{
    if (!string.Equals((name ?? "").Trim(), settings.AppName, StringComparison.Ordinal) ||
        !string.Equals((ownerId ?? "").Trim(), settings.OwnerId, StringComparison.Ordinal))
    {
        return (false, "Invalid application credentials.");
    }

    // Reject the leaked legacy shared secret if an outdated or fake script tries replaying it.
    string trimmedSecret = (secret ?? "").Trim();
    if (!string.IsNullOrEmpty(trimmedSecret) &&
        string.Equals(trimmedSecret, "fb851f2397b84fa5774b591c6860c12f473a746735781385", StringComparison.OrdinalIgnoreCase))
    {
        return (false, "Client build outdated. Please download latest version.");
    }

    if (settings.MaintenanceMode)
    {
        string msg = string.IsNullOrWhiteSpace(settings.MaintenanceMessage)
            ? "Application is currently under maintenance."
            : settings.MaintenanceMessage;
        return (false, msg);
    }

    if (!string.IsNullOrWhiteSpace(settings.Version) &&
        !string.IsNullOrWhiteSpace(version) &&
        !string.Equals(version.Trim(), settings.Version.Trim(), StringComparison.OrdinalIgnoreCase))
    {
        return (false, $"Outdated client version ({version}). Please update to v{settings.Version}.");
    }

    return (true, "");
}

static string GetClientIp(HttpContext ctx)
{
    string? forwarded = ctx.Request.Headers["X-Forwarded-For"].FirstOrDefault();
    if (!string.IsNullOrWhiteSpace(forwarded))
        return forwarded.Split(',')[0].Trim();
    return ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}

static string FormatExpiryText(long? expiresAt)
{
    if (!expiresAt.HasValue || expiresAt.Value <= 0) return "Lifetime";
    return DateTimeOffset.FromUnixTimeSeconds(expiresAt.Value).ToLocalTime().ToString("dd MMM yyyy");
}

static void LoadDotEnv(string rootDir)
{
    string envPath = Path.Combine(rootDir, ".env");
    if (!File.Exists(envPath)) return;

    foreach (string rawLine in File.ReadLines(envPath))
    {
        string line = rawLine.Trim();
        if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
        int eq = line.IndexOf('=');
        if (eq <= 0) continue;

        string key = line[..eq].Trim();
        string val = line[(eq + 1)..].Trim();
        if (val.Length >= 2 && ((val.StartsWith('"') && val.EndsWith('"')) || (val.StartsWith('\'') && val.EndsWith('\''))))
            val = val[1..^1];

        if (!string.IsNullOrEmpty(key) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable(key)))
            Environment.SetEnvironmentVariable(key, val);
    }
}

static byte[] LoadPayloadMasterKey()
{
    string? env = Environment.GetEnvironmentVariable("PAYLOAD_MASTER_KEY");
    if (!string.IsNullOrWhiteSpace(env))
    {
        try
        {
            byte[] raw = Convert.FromBase64String(env.Trim());
            if (raw.Length == 32) return raw;
        }
        catch { }
    }
    return Convert.FromBase64String("ysvUDpw2F6uZvQ/Py31dEj/h+N4b8ZJOei9ryLBCjlE=");
}

static ECDsa LoadServerSigningKey()
{
    string? env = Environment.GetEnvironmentVariable("SIGNING_PRIVATE_KEY");
    string privB64 = !string.IsNullOrWhiteSpace(env)
        ? env.Trim()
        : "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgiMwUPhBfoNto5N5Ehyx0x4UaBiLIDXjCcHwbj3rgfXChRANCAASjqXpXCCRTIG3OmHC8Of7HpncdWmy7Jp3uDHGOua15oeTJqu7drCufYQtbqsRUS2ZZreDmgGGgmO5E1F3MAIdu";
    var ecdsa = ECDsa.Create();
    ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(privB64), out _);
    return ecdsa;
}

object SignSimpleFailure(
    string route, string message, string hwid, bool hwidAppended, bool hwidAuthorized,
    bool hwidUnauthorized, bool hwidBlocked, string? nonce, bool selfDelete = false)
{
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    string sig = SignClientResponseEcdsa(
        serverSigningKey, route, false, hwidAuthorized, hwidAppended, hwid, "",
        false, "N/A", "", "", now, 0, "", "", nonce);
    return new
    {
        success = false,
        message,
        hwidAppended,
        hwidAuthorized,
        hwidUnauthorized,
        hwidBlocked,
        selfDelete,
        issuedAt = now,
        expiresAt = 0L,
        sig
    };
}

object BuildSignedAuthSuccess(
    string route, AppSettings settings, string hwid, string hwProof, string username, string role, bool isAdmin,
    string expiryText, long expiryUnix, string? clientPubB64, string? nonce, long now, string ip,
    string message, string? existingSessionId = null, bool shadowBan = false)
{
    string sessionId = string.IsNullOrWhiteSpace(existingSessionId)
        ? Guid.NewGuid().ToString("N")
        : existingSessionId;
    long sessionExp = now + SessionTtlSeconds;

    // Layer H Shadow-Ban: issue a decoy master key so HTTP 200 succeeds cleanly while core fails downstream.
    byte[] effectiveKey = shadowBan ? RandomNumberGenerator.GetBytes(32) : payloadMasterKey;
    if (!TryWrapPayloadWithEcdh(effectiveKey, clientPubB64, route, hwid, sessionId, nonce, out string serverPubB64, out string wrappedKeyB64))
    {
        return SignSimpleFailure(route, "Invalid client ECDH handshake.", hwid, true, false, false, false, nonce);
    }

    if (string.IsNullOrWhiteSpace(existingSessionId))
        repo.CreateSession(sessionId, username, role, hwid, now, sessionExp, ip, hwProof);

    string sig = SignClientResponseEcdsa(
        serverSigningKey, route, true, true, true, hwid, hwProof, isAdmin, expiryText, username,
        sessionId, now, sessionExp, serverPubB64, wrappedKeyB64, nonce);

    return new
    {
        success = true,
        message,
        appName = settings.AppName,
        version = settings.Version,
        username,
        role,
        isAdmin,
        expiry = expiryText,
        expiryUnix,
        hwidAppended = true,
        hwidAuthorized = true,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        sessionId,
        issuedAt = now,
        expiresAt = sessionExp,
        serverPub = serverPubB64,
        payloadKey = wrappedKeyB64,
        sig
    };
}

static bool TryWrapPayloadWithEcdh(
    byte[] masterKey, string? clientPubB64, string route, string hwid, string sessionId, string? nonce,
    out string serverPubB64, out string wrappedB64)
{
    serverPubB64 = "";
    wrappedB64 = "";
    if (string.IsNullOrWhiteSpace(clientPubB64)) return false;

    byte[]? shared = null;
    byte[]? wrapKey = null;
    byte[] plain64 = new byte[64];
    try
    {
        byte[] clientPubBytes = Convert.FromBase64String(clientPubB64.Trim());
        using var clientEcdh = ECDiffieHellman.Create();
        clientEcdh.ImportSubjectPublicKeyInfo(clientPubBytes, out _);

        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        serverPubB64 = Convert.ToBase64String(serverEcdh.ExportSubjectPublicKeyInfo());

        shared = serverEcdh.DeriveKeyFromHash(clientEcdh.PublicKey, HashAlgorithmName.SHA256);
        wrapKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            shared,
            32,
            Encoding.UTF8.GetBytes($"{sessionId}|{nonce ?? ""}"),
            Encoding.UTF8.GetBytes("ElysiumX-Core-v2"));

        Buffer.BlockCopy(masterKey, 0, plain64, 0, 32);
        RandomNumberGenerator.Fill(plain64.AsSpan(32, 32)); // per-session secret

        byte[] gcmNonce = RandomNumberGenerator.GetBytes(12);
        byte[] ct = new byte[64];
        byte[] tag = new byte[16];
        byte[] aad = Encoding.UTF8.GetBytes($"{route}|{hwid}|{sessionId}|{nonce ?? ""}");

        using (var aesGcm = new AesGcm(wrapKey, 16))
            aesGcm.Encrypt(gcmNonce, plain64, ct, tag, aad);

        byte[] outBuf = new byte[12 + 64 + 16];
        Buffer.BlockCopy(gcmNonce, 0, outBuf, 0, 12);
        Buffer.BlockCopy(ct, 0, outBuf, 12, 64);
        Buffer.BlockCopy(tag, 0, outBuf, 76, 16);
        wrappedB64 = Convert.ToBase64String(outBuf);
        return true;
    }
    catch
    {
        return false;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(plain64);
        if (shared != null) CryptographicOperations.ZeroMemory(shared);
        if (wrapKey != null) CryptographicOperations.ZeroMemory(wrapKey);
    }
}

static string SignClientResponseEcdsa(
    ECDsa signingKey, string route, bool success, bool hwidAuthorized, bool hwidAppended, string hwid, string hwProof,
    bool isAdmin, string expiry, string username, string sessionId, long issuedAt, long expiresAt,
    string serverPubB64, string payloadKey, string? nonce)
{
    string canonical = $"ElysiumX-Sig-v2|{route}|{(success ? 1 : 0)}|{(hwidAuthorized ? 1 : 0)}|{(hwidAppended ? 1 : 0)}|{hwid}|{hwProof}|{(isAdmin ? 1 : 0)}|{expiry}|{username}|{sessionId}|{issuedAt}|{expiresAt}|{serverPubB64}|{payloadKey}|{nonce ?? ""}";
    byte[] sig = signingKey.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256);
    return Convert.ToBase64String(sig);
}
