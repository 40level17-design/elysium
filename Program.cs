using System.Collections.Concurrent;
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
var rateLimits = new ConcurrentDictionary<string, (int count, long windowStart)>(StringComparer.Ordinal);
var seenNonces = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);

app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api/v1"))
    {
        string ip = GetClientIp(ctx);
        long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var entry = rateLimits.AddOrUpdate(
            ip,
            _ => (1, nowSec),
            (_, cur) => (nowSec - cur.windowStart >= 60) ? (1, nowSec) : (cur.count + 1, cur.windowStart));
        if (entry.count > 30)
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

app.MapPost("/api/v1/init", (ClientInitRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    var check = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!check.Ok)
        return Results.Ok(new { success = false, message = check.Error, hwidAuthorized = false, selfDelete = false });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid or replayed request nonce.", hwidAuthorized = false, selfDelete = false });

    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidCheck = EvaluateHwidAccess(hwid, settings, now);

    if (settings.HwidStartupEnforce && !hwidCheck.Ok)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("init", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new
        {
            success = false,
            message = hwidCheck.Error,
            hwidAppended = false,
            hwidAuthorized = false,
            hwidUnauthorized = true,
            hwidBlocked = !string.IsNullOrWhiteSpace(hwid),
            selfDelete = true
        });
    }

    if (hwidCheck.Blocked)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("init", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new
        {
            success = false,
            message = hwidCheck.Error,
            hwidAppended = false,
            hwidAuthorized = false,
            hwidUnauthorized = true,
            hwidBlocked = true,
            selfDelete = true
        });
    }

    if (hwidCheck.Ok && hwidCheck.Entry is not null)
    {
        var entry = hwidCheck.Entry;
        bgWriteQueue.Writer.TryWrite(() => repo.RecordHwidLogin(entry.Id, ip));
        bool isAdmin = entry.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
        string expiryText = FormatExpiryText(entry.ExpiresAt);
        string displayUser = string.IsNullOrWhiteSpace(entry.Note) ? entry.Hwid : entry.Note;
        string pKey = WrapPayloadKey(payloadMasterKey, settings.AppSecret, "init", hwid, req.Nonce);
        return Results.Ok(new
        {
            success = true,
            message = "Initialized.",
            appName = settings.AppName,
            version = settings.Version,
            hwidAppended = true,
            hwidAuthorized = true,
            hwidUnauthorized = false,
            hwidBlocked = false,
            selfDelete = false,
            username = displayUser,
            role = entry.Role,
            isAdmin,
            expiry = expiryText,
            expiryUnix = entry.ExpiresAt ?? 0,
            payloadKey = pKey,
            sig = SignClientResponse(settings.AppSecret, "init", true, true, true, hwid, isAdmin, expiryText, displayUser, pKey, req.Nonce)
        });
    }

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
        sig = SignClientResponse(settings.AppSecret, "init", true, false, false, hwid, false, "N/A", "", "", req.Nonce)
    });
});

app.MapPost("/api/v1/hwid", (ClientHwidRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(new { success = false, message = appCheck.Error, hwidAuthorized = false, selfDelete = false });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid or replayed request nonce.", hwidAuthorized = false, selfDelete = false });

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidCheck = EvaluateHwidAccess(hwid, settings, now);
    if (!hwidCheck.Ok || hwidCheck.Entry is null)
    {
        string subject = string.IsNullOrWhiteSpace(hwid) ? "missing-hwid" : hwid;
        BlockRejectedHwid(hwid, hwidCheck.Error, subject, ip);
        LogAndNotify("hwid", subject, false, hwidCheck.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new
        {
            success = false,
            message = hwidCheck.Error,
            hwidAppended = false,
            hwidAuthorized = false,
            hwidUnauthorized = true,
            hwidBlocked = !string.IsNullOrWhiteSpace(hwid),
            selfDelete = true
        });
    }

    var entry = hwidCheck.Entry;
    bgWriteQueue.Writer.TryWrite(() => repo.RecordHwidLogin(entry.Id, ip));
    bool isAdmin = entry.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(entry.ExpiresAt);
    string displayName = string.IsNullOrWhiteSpace(entry.Note) ? entry.Hwid : entry.Note;
    LogAndNotify("hwid", displayName, true, $"HWID authenticated ({entry.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    string pKey = WrapPayloadKey(payloadMasterKey, settings.AppSecret, "hwid", hwid, req.Nonce);
    return Results.Ok(new
    {
        success = true,
        message = "HWID authenticated.",
        username = displayName,
        role = entry.Role,
        isAdmin,
        expiry = expiryText,
        expiryUnix = entry.ExpiresAt ?? 0,
        hwidAppended = true,
        hwidAuthorized = true,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        payloadKey = pKey,
        sig = SignClientResponse(settings.AppSecret, "hwid", true, true, true, hwid, isAdmin, expiryText, displayName, pKey, req.Nonce)
    });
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
        return Results.Ok(new { success = false, message = appCheck.Error, hwidAppended = false, hwidAuthorized = false });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid or replayed request nonce.", hwidAppended = false, hwidAuthorized = false });

    if (string.IsNullOrWhiteSpace(hwid))
    {
        LogAndNotify("login", username, false, "HWID missing.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "Hardware ID is required.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = false, selfDelete = true });
    }

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, username, ip);
        LogAndNotify("login", username, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = hwidPolicy.Error, hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
    }

    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        return Results.Ok(new { success = false, message = "Username and password are required.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });

    var user = repo.GetUserByUsername(username);
    if (user is null || !SecurityHelper.VerifyPassword(password, user.PasswordHash))
    {
        LogAndNotify("login", username, false, "Invalid username or password.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "Invalid username or password.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    if (user.Banned)
    {
        string msg = string.IsNullOrWhiteSpace(user.BanReason) ? "Account is banned." : $"Banned: {user.BanReason}";
        LogAndNotify("login", username, false, msg, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = msg, hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    if (user.ExpiresAt.HasValue && user.ExpiresAt.Value <= now)
    {
        LogAndNotify("login", username, false, "Subscription expired.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "Subscription expired. Contact admin to renew.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false, selfDelete = false });
    }

    if (user.HwidLock && !string.IsNullOrWhiteSpace(user.Hwid) && !string.Equals(user.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"HWID mismatch for user '{username}'", username, ip);
        LogAndNotify("login", username, false, "HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "HWID mismatch. Your HWID has been blocked; unblock via website.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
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

    string pKey = WrapPayloadKey(payloadMasterKey, settings.AppSecret, "login", hwid, req.Nonce);
    return Results.Ok(new
    {
        success = true,
        message = "Authenticated.",
        username = user.Username,
        role = user.Role,
        isAdmin,
        expiry = expiryText,
        expiryUnix = user.ExpiresAt ?? 0,
        hwidAppended = true,
        hwidAuthorized = true,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        payloadKey = pKey,
        sig = SignClientResponse(settings.AppSecret, "login", true, true, true, hwid, isAdmin, expiryText, user.Username, pKey, req.Nonce)
    });
});

app.MapPost("/api/v1/license", (ClientLicenseRequest req, HttpContext ctx) =>
{
    var settings = repo.GetSettings();
    string ip = GetClientIp(ctx);
    string keyVal = (req.Key ?? "").Trim();
    string hwid = (req.Hwid ?? "").Trim();

    var appCheck = ValidateApp(settings, req.Name, req.OwnerId, req.Secret, req.Version);
    if (!appCheck.Ok)
        return Results.Ok(new { success = false, message = appCheck.Error, hwidAppended = false, hwidAuthorized = false });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid or replayed request nonce.", hwidAppended = false, hwidAuthorized = false });

    if (string.IsNullOrWhiteSpace(hwid))
        return Results.Ok(new { success = false, message = "Hardware ID is required.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = false, selfDelete = true });

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, keyVal, ip);
        LogAndNotify("license", keyVal, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = hwidPolicy.Error, hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
    }

    if (string.IsNullOrWhiteSpace(keyVal))
        return Results.Ok(new { success = false, message = "License key is required.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });

    var key = repo.GetKeyByValue(keyVal);
    if (key is null)
    {
        LogAndNotify("license", keyVal, false, "Invalid license key.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "Invalid license key.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    if (key.Banned)
    {
        LogAndNotify("license", key.Key, false, "License key is banned.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "License key is banned.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    long? expiresAt = key.ExpiresAt;
    if (!key.Used)
    {
        expiresAt = key.DurationDays <= 0 ? null : now + (long)key.DurationDays * 86400L;
    }
    else if (expiresAt.HasValue && expiresAt.Value <= now)
    {
        LogAndNotify("license", key.Key, false, "License key expired.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "License key expired.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    if (key.HwidLock && !string.IsNullOrWhiteSpace(key.Hwid) && !string.Equals(key.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"License HWID mismatch for '{key.Key}'", key.Key, ip);
        LogAndNotify("license", key.Key, false, "License HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "License is locked to another PC. Your HWID has been blocked; unblock via website.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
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

    string pKey = WrapPayloadKey(payloadMasterKey, settings.AppSecret, "license", hwid, req.Nonce);
    return Results.Ok(new
    {
        success = true,
        message = "License authenticated.",
        username = key.Key,
        role = key.Role,
        isAdmin,
        expiry = expiryText,
        expiryUnix = expiresAt ?? 0,
        hwidAppended = true,
        hwidAuthorized = true,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        payloadKey = pKey,
        sig = SignClientResponse(settings.AppSecret, "license", true, true, true, hwid, isAdmin, expiryText, key.Key, pKey, req.Nonce)
    });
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
        return Results.Ok(new { success = false, message = appCheck.Error, hwidAppended = false, hwidAuthorized = false });
    if (!ConsumeNonce(req.Nonce))
        return Results.Ok(new { success = false, message = "Invalid or replayed request nonce.", hwidAppended = false, hwidAuthorized = false });
    if (string.IsNullOrWhiteSpace(hwid))
        return Results.Ok(new { success = false, message = "Hardware ID is required.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = false, selfDelete = true });

    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var hwidPolicy = VerifyLoginHwidPolicy(hwid, settings, now);
    if (!hwidPolicy.Ok)
    {
        BlockRejectedHwid(hwid, hwidPolicy.Error, username, ip);
        LogAndNotify("register", username, false, hwidPolicy.Error, ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = hwidPolicy.Error, hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
    }

    if (string.IsNullOrWhiteSpace(username) || username.Length < 3)
        return Results.Ok(new { success = false, message = "Username must be at least 3 characters.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    if (string.IsNullOrWhiteSpace(password) || password.Length < 4)
        return Results.Ok(new { success = false, message = "Password must be at least 4 characters.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    if (string.IsNullOrWhiteSpace(keyVal))
        return Results.Ok(new { success = false, message = "License key is required.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });

    if (repo.GetUserByUsername(username) is not null)
        return Results.Ok(new { success = false, message = "Username already exists.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });

    var key = repo.GetKeyByValue(keyVal);
    if (key is null || key.Banned || key.Used)
    {
        LogAndNotify("register", username, false, "Invalid or already used license key.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "Invalid or already used license key.", hwidAppended = hwidPolicy.Appended, hwidAuthorized = false });
    }

    if (key.HwidLock && !string.IsNullOrWhiteSpace(key.Hwid) &&
        !string.Equals(key.Hwid, hwid, StringComparison.OrdinalIgnoreCase))
    {
        BlockRejectedHwid(hwid, $"Pre-bound key HWID mismatch for '{key.Key}'", username, ip);
        LogAndNotify("register", username, false, "Pre-bound key HWID mismatch.", ip, hwid, settings.DiscordWebhook);
        return Results.Ok(new { success = false, message = "License key is restricted to another HWID.", hwidAppended = false, hwidAuthorized = false, hwidUnauthorized = true, hwidBlocked = true, selfDelete = true });
    }

    var user = repo.CreateUser(username, password, key.Role, key.DurationDays, key.HwidLock, $"Registered via {key.Key}");
    if (user.HwidLock && !string.IsNullOrWhiteSpace(hwid))
        repo.RecordUserLogin(user.Id, hwid, ip);
    repo.ActivateLicenseKey(key.Id, user.Username, key.HwidLock ? hwid : "", user.ExpiresAt);

    bool isAdmin = user.Role.Equals("admin", StringComparison.OrdinalIgnoreCase);
    string expiryText = FormatExpiryText(user.ExpiresAt);
    LogAndNotify("register", user.Username, true, $"Registered with key {key.Key} ({user.Role}, {expiryText}).", ip, hwid, settings.DiscordWebhook);

    string pKey = WrapPayloadKey(payloadMasterKey, settings.AppSecret, "register", hwid, req.Nonce);
    return Results.Ok(new
    {
        success = true,
        message = "Account registered and activated.",
        username = user.Username,
        role = user.Role,
        isAdmin,
        expiry = expiryText,
        expiryUnix = user.ExpiresAt ?? 0,
        hwidAppended = true,
        hwidAuthorized = true,
        hwidUnauthorized = false,
        hwidBlocked = false,
        selfDelete = false,
        payloadKey = pKey,
        sig = SignClientResponse(settings.AppSecret, "register", true, true, true, hwid, isAdmin, expiryText, user.Username, pKey, req.Nonce)
    });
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
        h.CreatedAt
    });
    return Results.Ok(entries);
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

(bool Ok, string Error, bool SelfDelete, bool Appended) VerifyLoginHwidPolicy(string hwid, AppSettings settings, long now)
{
    var blocked = repo.GetBlockedHwidByValue(hwid);
    if (blocked is not null)
        return (false, $"HWID is blocked ({blocked.Reason}). Unblock it only from the website.", true, false);

    // Always require an active appended HWID in hwid_entries when whitelist/startup enforcement is active (default),
    // and reflect exact hwidAppended status either way.
    var entry = repo.GetHwidEntryByValue(hwid);
    bool appended = entry is not null && !entry.Banned && (!entry.ExpiresAt.HasValue || entry.ExpiresAt.Value > now);

    if (settings.HwidWhitelistOnly || settings.HwidStartupEnforce)
    {
        var wlCheck = EvaluateHwidAccess(hwid, settings, now);
        return (wlCheck.Ok, wlCheck.Error, wlCheck.SelfDelete, appended);
    }

    if (entry is not null)
    {
        if (entry.Banned)
        {
            string msg = string.IsNullOrWhiteSpace(entry.BanReason) ? "HWID is banned." : $"HWID banned: {entry.BanReason}";
            return (false, msg, true, false);
        }
        if (entry.ExpiresAt.HasValue && entry.ExpiresAt.Value <= now)
            return (false, "HWID access expired. Contact admin to renew.", true, false);
    }
    return (true, "", false, appended);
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
        !string.Equals((ownerId ?? "").Trim(), settings.OwnerId, StringComparison.Ordinal) ||
        !string.Equals((secret ?? "").Trim(), settings.AppSecret, StringComparison.Ordinal))
    {
        return (false, "Invalid application credentials.");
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
    return Convert.FromBase64String("qDWBtV7sNtgrrl0Wp0XXYgR8b029oQazI5Q7zSnwIf0=");
}

static string WrapPayloadKey(byte[] masterKey, string appSecret, string route, string hwid, string? nonce)
{
    byte[] wrapKey = SHA256.HashData(Encoding.UTF8.GetBytes($"{appSecret}|{route}|{hwid}|{nonce ?? ""}|ElysiumX-KeyWrap-v1"));
    byte[] wrapped = new byte[32];
    for (int i = 0; i < 32; i++)
        wrapped[i] = (byte)(masterKey[i] ^ wrapKey[i]);
    return Convert.ToBase64String(wrapped);
}

static string SignClientResponse(
    string appSecret, string route, bool success, bool hwidAuthorized, bool hwidAppended, string hwid,
    bool isAdmin, string expiry, string username, string payloadKey, string? nonce)
{
    byte[] key = Encoding.UTF8.GetBytes($"{appSecret}|{nonce ?? ""}|ElysiumX-Sig-v1");
    byte[] data = Encoding.UTF8.GetBytes($"{route}|{(success ? 1 : 0)}|{(hwidAuthorized ? 1 : 0)}|{(hwidAppended ? 1 : 0)}|{hwid}|{(isAdmin ? 1 : 0)}|{expiry}|{username}|{payloadKey}");
    return Convert.ToBase64String(HMACSHA256.HashData(key, data));
}
