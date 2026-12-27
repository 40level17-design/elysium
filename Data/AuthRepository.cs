using System.Data.Common;
using ElysiumXAuth.Models;
using ElysiumXAuth.Services;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace ElysiumXAuth.Data;

public sealed class AuthRepository
{
    private readonly bool _isPostgres;
    private readonly string _connectionString;
    private volatile AppSettings? _cachedSettings;

    public string ProviderName => _isPostgres ? "PostgreSQL" : "SQLite";

    public AuthRepository(IConfiguration config)
    {
        string? databaseUrl = Environment.GetEnvironmentVariable("DATABASE_URL")
            ?? config["Database:ConnectionString"];

        if (!string.IsNullOrWhiteSpace(databaseUrl))
        {
            _isPostgres = true;
            _connectionString = BuildPostgresConnectionString(databaseUrl);
        }
        else
        {
            _isPostgres = false;
            string dataDir = Environment.GetEnvironmentVariable("DATA_DIR")
                ?? Path.Combine(AppContext.BaseDirectory, "data");
            Directory.CreateDirectory(dataDir);
            string dbPath = Path.Combine(dataDir, "elysiumx_auth.db");
            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWriteCreate
            }.ToString();
        }
    }

    private static string BuildPostgresConnectionString(string url)
    {
        if (!url.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) &&
            !url.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
        {
            return url;
        }

        var uri = new Uri(url);
        string[] userInfo = uri.UserInfo.Split(':', 2);
        var builder = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.Port > 0 ? uri.Port : 5432,
            Database = uri.AbsolutePath.TrimStart('/'),
            Username = Uri.UnescapeDataString(userInfo[0]),
            Password = userInfo.Length > 1 ? Uri.UnescapeDataString(userInfo[1]) : string.Empty,
            SslMode = SslMode.Require
        };
        return builder.ToString();
    }

    private DbConnection OpenConnection()
    {
        DbConnection conn = _isPostgres
            ? new NpgsqlConnection(_connectionString)
            : new SqliteConnection(_connectionString);
        conn.Open();
        return conn;
    }

    public void Initialize()
    {
        using var conn = OpenConnection();
        string idCol = _isPostgres ? "BIGSERIAL PRIMARY KEY" : "INTEGER PRIMARY KEY AUTOINCREMENT";

        Execute(conn, $@"
            CREATE TABLE IF NOT EXISTS app_settings (
                id INTEGER PRIMARY KEY,
                app_name TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                app_secret TEXT NOT NULL,
                version TEXT NOT NULL,
                maintenance_mode INTEGER NOT NULL DEFAULT 0,
                maintenance_message TEXT NOT NULL DEFAULT '',
                hwid_lock_default INTEGER NOT NULL DEFAULT 1,
                hwid_whitelist_only INTEGER NOT NULL DEFAULT 1,
                hwid_startup_enforce INTEGER NOT NULL DEFAULT 1,
                auto_delete_on_hwid_fail INTEGER NOT NULL DEFAULT 1,
                discord_webhook TEXT NOT NULL DEFAULT '',
                admin_username TEXT NOT NULL,
                admin_password_hash TEXT NOT NULL,
                token_secret TEXT NOT NULL,
                updated_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_users (
                id {idCol},
                app_id BIGINT NOT NULL DEFAULT 1,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'client',
                hwid TEXT NOT NULL DEFAULT '',
                hwid_lock INTEGER NOT NULL DEFAULT 1,
                expires_at BIGINT NULL,
                banned INTEGER NOT NULL DEFAULT 0,
                ban_reason TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                last_login_at BIGINT NULL,
                last_ip TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL,
                hw_proof TEXT NOT NULL DEFAULT '',
                UNIQUE (app_id, username)
            );

            CREATE TABLE IF NOT EXISTS license_keys (
                id {idCol},
                license_key TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'client',
                duration_days INTEGER NOT NULL DEFAULT 30,
                hwid TEXT NOT NULL DEFAULT '',
                hwid_lock INTEGER NOT NULL DEFAULT 1,
                used INTEGER NOT NULL DEFAULT 0,
                used_by TEXT NOT NULL DEFAULT '',
                used_at BIGINT NULL,
                expires_at BIGINT NULL,
                banned INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hwid_entries (
                id {idCol},
                app_id BIGINT NOT NULL DEFAULT 1,
                hwid TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'client',
                expires_at BIGINT NULL,
                banned INTEGER NOT NULL DEFAULT 0,
                ban_reason TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                last_login_at BIGINT NULL,
                last_ip TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL,
                hw_proof TEXT NOT NULL DEFAULT '',
                UNIQUE (app_id, hwid)
            );

            CREATE TABLE IF NOT EXISTS blocked_hwids (
                id {idCol},
                hwid TEXT NOT NULL UNIQUE,
                reason TEXT NOT NULL DEFAULT '',
                attempted_user TEXT NOT NULL DEFAULT '',
                last_ip TEXT NOT NULL DEFAULT '',
                attempt_count INTEGER NOT NULL DEFAULT 1,
                blocked_at BIGINT NOT NULL,
                last_attempt_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_id TEXT PRIMARY KEY,
                subject TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'client',
                hwid TEXT NOT NULL DEFAULT '',
                issued_at BIGINT NOT NULL,
                expires_at BIGINT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                last_seen_at BIGINT NOT NULL,
                last_ip TEXT NOT NULL DEFAULT '',
                hw_proof TEXT NOT NULL DEFAULT '',
                manifest_hash TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS auth_devices (
                id {idCol},
                hwid TEXT NOT NULL UNIQUE,
                device_pub TEXT NOT NULL,
                assurance TEXT NOT NULL DEFAULT 'tpm2',
                created_at BIGINT NOT NULL,
                last_seen_at BIGINT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS auth_challenges (
                challenge TEXT PRIMARY KEY,
                expires_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tamper_events (
                id {idCol},
                hwid_hash TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                detail_code INTEGER NOT NULL DEFAULT 0,
                ip TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS so_watermarks (
                id {idCol},
                slot_id INTEGER NOT NULL,
                subject TEXT NOT NULL DEFAULT '',
                hwid TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                canary TEXT NOT NULL,
                elf_sha256 TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_apps (
                id {idCol},
                app_name TEXT NOT NULL UNIQUE,
                owner_id TEXT NOT NULL,
                app_secret TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '1.0',
                maintenance_mode INTEGER NOT NULL DEFAULT 0,
                maintenance_message TEXT NOT NULL DEFAULT '',
                discord_webhook TEXT NOT NULL DEFAULT '',
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS resellers (
                id {idCol},
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                app_id BIGINT NOT NULL DEFAULT 1,
                banned INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_logs (
                id {idCol},
                username TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                success INTEGER NOT NULL,
                message TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                hwid TEXT NOT NULL DEFAULT '',
                created_at BIGINT NOT NULL
            );
        ");

        if (!_isPostgres)
        {
            try
            {
                Execute(conn, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;");
            }
            catch { }
        }

        EnsureSettingsColumns(conn);
        EnsureColumn(conn, "hwid_entries", "hw_proof", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "hwid_entries", "shadow_banned", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "auth_sessions", "hw_proof", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "auth_sessions", "manifest_hash", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "auth_users", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "license_keys", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "hwid_entries", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "auth_sessions", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "auth_logs", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "custom_apps", "owner_id", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "custom_apps", "app_secret", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "custom_apps", "version", "TEXT NOT NULL DEFAULT '1.0'");
        EnsureColumn(conn, "custom_apps", "maintenance_mode", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "custom_apps", "maintenance_message", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "custom_apps", "discord_webhook", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "custom_apps", "is_default", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "custom_apps", "created_at", "BIGINT NOT NULL DEFAULT 0");
        EnsureColumn(conn, "resellers", "password_hash", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "resellers", "app_id", "BIGINT NOT NULL DEFAULT 1");
        EnsureColumn(conn, "resellers", "banned", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "resellers", "note", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "resellers", "created_at", "BIGINT NOT NULL DEFAULT 0");

        if (_isPostgres)
        {
            try
            {
                Execute(conn, @"
                    ALTER TABLE auth_users DROP CONSTRAINT IF EXISTS auth_users_username_key;
                    ALTER TABLE hwid_entries DROP CONSTRAINT IF EXISTS hwid_entries_hwid_key;
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_app_username ON auth_users (app_id, LOWER(username));
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_hwid_entries_app_hwid ON hwid_entries (app_id, LOWER(hwid));
                    DO $$
                    DECLARE r RECORD;
                    BEGIN
                        IF EXISTS (
                            SELECT 1 FROM information_schema.columns
                            WHERE table_schema = 'public' AND table_name = 'resellers' AND column_name = 'banned' AND data_type = 'boolean'
                        ) THEN
                            ALTER TABLE resellers ALTER COLUMN banned DROP DEFAULT;
                            ALTER TABLE resellers ALTER COLUMN banned TYPE INTEGER USING (CASE WHEN banned THEN 1 ELSE 0 END);
                            ALTER TABLE resellers ALTER COLUMN banned SET DEFAULT 0;
                        END IF;
                        FOR r IN
                            SELECT column_name
                            FROM information_schema.columns
                            WHERE table_schema = 'public'
                              AND table_name = 'resellers'
                              AND is_nullable = 'NO'
                              AND column_name NOT IN ('id', 'username', 'password_hash', 'app_id', 'banned', 'note', 'created_at')
                        LOOP
                            EXECUTE format('ALTER TABLE resellers ALTER COLUMN %I DROP NOT NULL', r.column_name);
                        END LOOP;
                    END $$;
                ");
            }
            catch { }
        }

        Execute(conn, @"
            CREATE INDEX IF NOT EXISTS idx_auth_users_lower_username ON auth_users (LOWER(username));
            CREATE INDEX IF NOT EXISTS idx_license_keys_lower_key ON license_keys (LOWER(license_key));
            CREATE INDEX IF NOT EXISTS idx_hwid_entries_lower_hwid ON hwid_entries (LOWER(hwid));
            CREATE INDEX IF NOT EXISTS idx_blocked_hwids_lower_hwid ON blocked_hwids (LOWER(hwid));
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_hwid ON auth_sessions (LOWER(hwid));
            CREATE INDEX IF NOT EXISTS idx_auth_logs_created_at ON auth_logs (created_at);
            CREATE INDEX IF NOT EXISTS idx_auth_logs_app_id ON auth_logs (app_id, id DESC);
        ");

        long count = ScalarLong(conn, "SELECT COUNT(*) FROM app_settings WHERE id = 1");
        if (count == 0)
        {
            string adminUser = Environment.GetEnvironmentVariable("ADMIN_USER") ?? "admin";
            string adminPass = Environment.GetEnvironmentVariable("ADMIN_PASS") ?? "admin123";
            string appName = Environment.GetEnvironmentVariable("APP_NAME") ?? "ElysiumX";
            string ownerId = Environment.GetEnvironmentVariable("OWNER_ID") ?? SecurityHelper.GenerateShortId(10);
            string appSecret = Environment.GetEnvironmentVariable("APP_SECRET") ?? SecurityHelper.GenerateHexSecret(24);
            string tokenSecret = Environment.GetEnvironmentVariable("AUTH_SECRET") ?? SecurityHelper.GenerateHexSecret(32);
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Execute(conn, @"
                INSERT INTO app_settings (
                    id, app_name, owner_id, app_secret, version, maintenance_mode, maintenance_message,
                    hwid_lock_default, hwid_whitelist_only, hwid_startup_enforce, auto_delete_on_hwid_fail,
                    discord_webhook, admin_username, admin_password_hash, token_secret, updated_at
                ) VALUES (
                    1, @app_name, @owner_id, @app_secret, @version, 0, @maint_msg,
                    1, 1, 1, 1,
                    '', @admin_user, @admin_hash, @token_secret, @updated_at
                )",
                ("@app_name", appName),
                ("@owner_id", ownerId),
                ("@app_secret", appSecret),
                ("@version", "1.0"),
                ("@maint_msg", "Server is under maintenance. Please try again later."),
                ("@admin_user", adminUser),
                ("@admin_hash", SecurityHelper.HashPassword(adminPass)),
                ("@token_secret", tokenSecret),
                ("@updated_at", now)
            );
        }
        else
        {
            string? envUser = Environment.GetEnvironmentVariable("ADMIN_USER");
            string? envPass = Environment.GetEnvironmentVariable("ADMIN_PASS");
            if (!string.IsNullOrWhiteSpace(envUser) || !string.IsNullOrWhiteSpace(envPass))
            {
                var current = ReadSettingsFromDb(conn);
                string newUser = !string.IsNullOrWhiteSpace(envUser) ? envUser.Trim() : current.AdminUsername;
                string newHash = !string.IsNullOrWhiteSpace(envPass) ? SecurityHelper.HashPassword(envPass) : current.AdminPasswordHash;
                Execute(conn,
                    "UPDATE app_settings SET admin_username = @u, admin_password_hash = @p, updated_at = @now WHERE id = 1",
                    ("@u", newUser), ("@p", newHash), ("@now", DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
            }
        }

        _cachedSettings = ReadSettingsFromDb(conn);
        EnsureSeedDefaultApp(conn, _cachedSettings);
        EnsureSeedAdminHwid(conn);
    }

    private static void EnsureSeedDefaultApp(DbConnection conn, AppSettings s)
    {
        long existing = ScalarLong(conn, "SELECT COUNT(*) FROM custom_apps");
        if (existing > 0) return;
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            INSERT INTO custom_apps (app_name, owner_id, app_secret, version, maintenance_mode, maintenance_message, discord_webhook, is_default, created_at)
            VALUES (@n, @o, @sec, @v, @m, @mm, @dw, 1, @now)",
            ("@n", s.AppName),
            ("@o", s.OwnerId),
            ("@sec", s.AppSecret),
            ("@v", s.Version),
            ("@m", s.MaintenanceMode ? 1 : 0),
            ("@mm", s.MaintenanceMessage ?? ""),
            ("@dw", s.DiscordWebhook ?? ""),
            ("@now", now));
    }

    private static void EnsureSeedAdminHwid(DbConnection conn)
    {
        string seedHwid = (Environment.GetEnvironmentVariable("ADMIN_HWID")
            ?? "S-1-5-21-883159762-3521695860-1521702229-1001").Trim();
        if (string.IsNullOrWhiteSpace(seedHwid)) return;

        using var checkCmd = CreateCommand(conn,
            "SELECT id, role FROM hwid_entries WHERE LOWER(hwid) = LOWER(@h) LIMIT 1",
            ("@h", seedHwid));
        using var r = checkCmd.ExecuteReader();
        if (r.Read())
        {
            long existingId = r.GetInt64(0);
            string existingRole = r.GetString(1);
            r.Close();
            if (!existingRole.Equals("admin", StringComparison.OrdinalIgnoreCase))
            {
                Execute(conn, "UPDATE hwid_entries SET role = 'admin', banned = 0 WHERE id = @id", ("@id", existingId));
            }
            return;
        }
        r.Close();

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            INSERT INTO hwid_entries (hwid, role, expires_at, banned, ban_reason, note, last_login_at, last_ip, created_at)
            VALUES (@h, 'admin', NULL, 0, '', 'Owner Admin', NULL, '', @now)",
            ("@h", seedHwid),
            ("@now", now)
        );
    }

    public AppSettings GetSettings()
    {
        var cached = _cachedSettings;
        if (cached is not null) return cached;

        using var conn = OpenConnection();
        var loaded = ReadSettingsFromDb(conn);
        _cachedSettings = loaded;
        return loaded;
    }

    private AppSettings ReadSettingsFromDb(DbConnection conn)
    {
        using var cmd = CreateCommand(conn, "SELECT * FROM app_settings WHERE id = 1");
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new InvalidOperationException("App settings not initialized.");
        return new AppSettings(
            r.GetString(r.GetOrdinal("app_name")),
            r.GetString(r.GetOrdinal("owner_id")),
            r.GetString(r.GetOrdinal("app_secret")),
            r.GetString(r.GetOrdinal("version")),
            r.GetInt32(r.GetOrdinal("maintenance_mode")) == 1,
            r.GetString(r.GetOrdinal("maintenance_message")),
            r.GetInt32(r.GetOrdinal("hwid_lock_default")) == 1,
            r.GetInt32(r.GetOrdinal("hwid_whitelist_only")) == 1,
            r.GetInt32(r.GetOrdinal("hwid_startup_enforce")) == 1,
            r.GetInt32(r.GetOrdinal("auto_delete_on_hwid_fail")) == 1,
            r.GetString(r.GetOrdinal("discord_webhook")),
            r.GetString(r.GetOrdinal("admin_username")),
            r.GetString(r.GetOrdinal("admin_password_hash")),
            r.GetString(r.GetOrdinal("token_secret")),
            r.GetInt64(r.GetOrdinal("updated_at"))
        );
    }

    private void EnsureSettingsColumns(DbConnection conn)
    {
        (string Name, int DefaultVal)[] cols =
        [
            ("hwid_whitelist_only", 1),
            ("hwid_startup_enforce", 1),
            ("auto_delete_on_hwid_fail", 1)
        ];

        if (_isPostgres)
        {
            foreach (var (name, defVal) in cols)
                Execute(conn, $"ALTER TABLE app_settings ADD COLUMN IF NOT EXISTS {name} INTEGER NOT NULL DEFAULT {defVal}");
            return;
        }

        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = CreateCommand(conn, "PRAGMA table_info(app_settings)"))
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
                existing.Add(r.GetString(r.GetOrdinal("name")));
        }

        foreach (var (name, defVal) in cols)
        {
            if (!existing.Contains(name))
                Execute(conn, $"ALTER TABLE app_settings ADD COLUMN {name} INTEGER NOT NULL DEFAULT {defVal}");
        }
    }

    private void EnsureColumn(DbConnection conn, string table, string column, string sqlType)
    {
        if (_isPostgres)
        {
            Execute(conn, $"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {sqlType}");
            return;
        }
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = CreateCommand(conn, $"PRAGMA table_info({table})"))
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
                existing.Add(r.GetString(r.GetOrdinal("name")));
        }
        if (!existing.Contains(column))
            Execute(conn, $"ALTER TABLE {table} ADD COLUMN {column} {sqlType}");
    }

    public void UpdateSettings(UpdateSettingsRequest req)
    {
        var current = GetSettings();
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            UPDATE app_settings SET
                app_name = COALESCE(NULLIF(@app_name, ''), app_name),
                version = COALESCE(NULLIF(@version, ''), version),
                maintenance_mode = @maint_mode,
                maintenance_message = @maint_msg,
                hwid_lock_default = @hwid_lock,
                hwid_whitelist_only = @hwid_whitelist_only,
                hwid_startup_enforce = @hwid_startup_enforce,
                auto_delete_on_hwid_fail = @auto_delete_on_hwid_fail,
                discord_webhook = @webhook,
                updated_at = @now
            WHERE id = 1",
            ("@app_name", (req.AppName ?? "").Trim()),
            ("@version", (req.Version ?? "").Trim()),
            ("@maint_mode", req.MaintenanceMode ? 1 : 0),
            ("@maint_msg", (req.MaintenanceMessage ?? "").Trim()),
            ("@hwid_lock", req.HwidLockDefault ? 1 : 0),
            ("@hwid_whitelist_only", (req.HwidWhitelistOnly ?? current.HwidWhitelistOnly) ? 1 : 0),
            ("@hwid_startup_enforce", (req.HwidStartupEnforce ?? current.HwidStartupEnforce) ? 1 : 0),
            ("@auto_delete_on_hwid_fail", (req.AutoDeleteOnHwidFail ?? current.AutoDeleteOnHwidFail) ? 1 : 0),
            ("@webhook", (req.DiscordWebhook ?? "").Trim()),
            ("@now", now)
        );
        _cachedSettings = ReadSettingsFromDb(conn);
        Execute(conn, @"
            UPDATE custom_apps SET
                app_name = @n, version = @v, maintenance_mode = @m,
                maintenance_message = @mm, discord_webhook = @dw
            WHERE is_default = 1",
            ("@n", _cachedSettings.AppName),
            ("@v", _cachedSettings.Version),
            ("@m", _cachedSettings.MaintenanceMode ? 1 : 0),
            ("@mm", _cachedSettings.MaintenanceMessage ?? ""),
            ("@dw", _cachedSettings.DiscordWebhook ?? ""));
    }

    public void UpdateHwidPolicy(UpdateHwidPolicyRequest req)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            UPDATE app_settings SET
                hwid_whitelist_only = @hwid_whitelist_only,
                hwid_startup_enforce = @hwid_startup_enforce,
                auto_delete_on_hwid_fail = @auto_delete_on_hwid_fail,
                updated_at = @now
            WHERE id = 1",
            ("@hwid_whitelist_only", req.HwidWhitelistOnly ? 1 : 0),
            ("@hwid_startup_enforce", req.HwidStartupEnforce ? 1 : 0),
            ("@auto_delete_on_hwid_fail", req.AutoDeleteOnHwidFail ? 1 : 0),
            ("@now", now)
        );
        _cachedSettings = ReadSettingsFromDb(conn);
        Execute(conn, @"
            UPDATE custom_apps SET
                app_name = @n, version = @v, maintenance_mode = @m,
                maintenance_message = @mm, discord_webhook = @dw
            WHERE is_default = 1",
            ("@n", _cachedSettings.AppName),
            ("@v", _cachedSettings.Version),
            ("@m", _cachedSettings.MaintenanceMode ? 1 : 0),
            ("@mm", _cachedSettings.MaintenanceMessage ?? ""),
            ("@dw", _cachedSettings.DiscordWebhook ?? ""));
    }

    public string RegenerateAppSecret()
    {
        using var conn = OpenConnection();
        string newSecret = SecurityHelper.GenerateHexSecret(24);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, "UPDATE app_settings SET app_secret = @s, updated_at = @now WHERE id = 1",
            ("@s", newSecret), ("@now", now));
        Execute(conn, "UPDATE custom_apps SET app_secret = @s WHERE is_default = 1", ("@s", newSecret));
        _cachedSettings = ReadSettingsFromDb(conn);
        return newSecret;
    }

    public void UpdateAdminCredentials(string newUsername, string? newPasswordHash)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (string.IsNullOrWhiteSpace(newPasswordHash))
        {
            Execute(conn, "UPDATE app_settings SET admin_username = @u, updated_at = @now WHERE id = 1",
                ("@u", newUsername), ("@now", now));
        }
        else
        {
            Execute(conn, "UPDATE app_settings SET admin_username = @u, admin_password_hash = @p, updated_at = @now WHERE id = 1",
                ("@u", newUsername), ("@p", newPasswordHash), ("@now", now));
        }
        _cachedSettings = ReadSettingsFromDb(conn);
        Execute(conn, @"
            UPDATE custom_apps SET
                app_name = @n, version = @v, maintenance_mode = @m,
                maintenance_message = @mm, discord_webhook = @dw
            WHERE is_default = 1",
            ("@n", _cachedSettings.AppName),
            ("@v", _cachedSettings.Version),
            ("@m", _cachedSettings.MaintenanceMode ? 1 : 0),
            ("@mm", _cachedSettings.MaintenanceMessage ?? ""),
            ("@dw", _cachedSettings.DiscordWebhook ?? ""));
    }

    public DashboardStats GetStats(long? appId = null)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long dayAgo = now - 86400;
        string appFilter = appId.HasValue ? " WHERE app_id = @app_id" : "";
        string appAnd = appId.HasValue ? " AND app_id = @app_id" : "";

        int totalUsers = 0, bannedUsers = 0, expiredUsers = 0, activeUsers = 0;
        using (var cmd = appId.HasValue
            ? CreateCommand(conn, $@"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN banned = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN banned = 0 AND expires_at IS NOT NULL AND expires_at <= @now THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN banned = 0 AND (expires_at IS NULL OR expires_at > @now) THEN 1 ELSE 0 END), 0)
                FROM auth_users WHERE app_id = @app_id", ("@now", now), ("@app_id", appId.Value))
            : CreateCommand(conn, @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN banned = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN banned = 0 AND expires_at IS NOT NULL AND expires_at <= @now THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN banned = 0 AND (expires_at IS NULL OR expires_at > @now) THEN 1 ELSE 0 END), 0)
                FROM auth_users", ("@now", now)))
        using (var r = cmd.ExecuteReader())
        {
            if (r.Read())
            {
                totalUsers = r.GetInt32(0);
                bannedUsers = r.GetInt32(1);
                expiredUsers = r.GetInt32(2);
                activeUsers = r.GetInt32(3);
            }
        }

        int totalKeys = 0, unusedKeys = 0, usedKeys = 0;
        using (var cmd = appId.HasValue
            ? CreateCommand(conn, @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN used = 0 AND banned = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN used = 1 THEN 1 ELSE 0 END), 0)
                FROM license_keys WHERE app_id = @app_id", ("@app_id", appId.Value))
            : CreateCommand(conn, @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN used = 0 AND banned = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN used = 1 THEN 1 ELSE 0 END), 0)
                FROM license_keys"))
        using (var r = cmd.ExecuteReader())
        {
            if (r.Read())
            {
                totalKeys = r.GetInt32(0);
                unusedKeys = r.GetInt32(1);
                usedKeys = r.GetInt32(2);
            }
        }

        int totalHwids = 0, activeHwids = 0;
        using (var cmd = appId.HasValue
            ? CreateCommand(conn, @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN banned = 0 AND (expires_at IS NULL OR expires_at > @now) THEN 1 ELSE 0 END), 0)
                FROM hwid_entries WHERE app_id = @app_id", ("@now", now), ("@app_id", appId.Value))
            : CreateCommand(conn, @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN banned = 0 AND (expires_at IS NULL OR expires_at > @now) THEN 1 ELSE 0 END), 0)
                FROM hwid_entries", ("@now", now)))
        using (var r = cmd.ExecuteReader())
        {
            if (r.Read())
            {
                totalHwids = r.GetInt32(0);
                activeHwids = r.GetInt32(1);
            }
        }

        int blockedHwids = (int)ScalarLong(conn, "SELECT COUNT(*) FROM blocked_hwids");
        int logins24h = (int)ScalarLong(conn, "SELECT COUNT(*) FROM auth_logs WHERE created_at >= @day", ("@day", dayAgo));

        return new DashboardStats(totalUsers, activeUsers, bannedUsers, expiredUsers, totalKeys, unusedKeys, usedKeys, totalHwids, activeHwids, blockedHwids, logins24h);
    }

    public List<AuthUser> GetUsers(string? search = null, long? appId = null)
    {
        using var conn = OpenConnection();
        bool hasSearch = !string.IsNullOrWhiteSpace(search);
        string sql = (appId.HasValue, hasSearch) switch
        {
            (true, true) => "SELECT * FROM auth_users WHERE app_id = @app_id AND (LOWER(username) LIKE @q OR LOWER(note) LIKE @q OR LOWER(hwid) LIKE @q) ORDER BY id DESC",
            (true, false) => "SELECT * FROM auth_users WHERE app_id = @app_id ORDER BY id DESC",
            (false, true) => "SELECT * FROM auth_users WHERE LOWER(username) LIKE @q OR LOWER(note) LIKE @q OR LOWER(hwid) LIKE @q ORDER BY id DESC",
            _ => "SELECT * FROM auth_users ORDER BY id DESC"
        };

        var parms = new List<(string, object)>();
        if (appId.HasValue) parms.Add(("@app_id", appId.Value));
        if (hasSearch) parms.Add(("@q", $"%{search!.Trim().ToLowerInvariant()}%"));

        using var cmd = CreateCommand(conn, sql, parms.ToArray());
        var list = new List<AuthUser>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadUser(r));
        return list;
    }

    public AuthUser? GetUserByUsername(string username, long appId = 1)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn,
            "SELECT * FROM auth_users WHERE app_id = @app_id AND LOWER(username) = LOWER(@u) LIMIT 1",
            ("@app_id", appId), ("@u", username.Trim()));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadUser(r) : null;
    }

    public AuthUser? GetUserById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM auth_users WHERE id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadUser(r) : null;
    }

    public AuthUser CreateUser(string username, string password, string role, int durationDays, bool hwidLock, string note, string? hwid = null, long appId = 1)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long? expiresAt = durationDays <= 0 ? null : now + (long)durationDays * 86400L;
        string cleanRole = role.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "client";

        long id = ScalarLong(conn, @"
            INSERT INTO auth_users (username, password_hash, role, hwid, hwid_lock, expires_at, banned, ban_reason, note, last_login_at, last_ip, created_at, app_id)
            VALUES (@u, @p, @role, @hwid, @hwid_lock, @exp, 0, '', @note, NULL, '', @now, @app_id)
            RETURNING id",
            ("@u", username.Trim()),
            ("@p", SecurityHelper.HashPassword(password)),
            ("@role", cleanRole),
            ("@hwid", (hwid ?? "").Trim()),
            ("@hwid_lock", hwidLock ? 1 : 0),
            ("@exp", (object?)expiresAt ?? DBNull.Value),
            ("@note", (note ?? "").Trim()),
            ("@now", now),
            ("@app_id", appId)
        );
        return GetUserById(id)!;
    }

    public AuthUser? UpdateUser(long id, UpdateUserRequest req)
    {
        var existing = GetUserById(id);
        if (existing is null) return null;

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string passwordHash = !string.IsNullOrWhiteSpace(req.Password)
            ? SecurityHelper.HashPassword(req.Password)
            : existing.PasswordHash;

        string role = !string.IsNullOrWhiteSpace(req.Role)
            ? (req.Role.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "client")
            : existing.Role;

        long? expiresAt = existing.ExpiresAt;
        if (req.MakeLifetime == true)
        {
            expiresAt = null;
        }
        else if (req.ExpiresAt.HasValue)
        {
            expiresAt = req.ExpiresAt.Value;
        }
        else if (req.AddDays.HasValue && req.AddDays.Value != 0)
        {
            long baseTs = existing.ExpiresAt.HasValue && existing.ExpiresAt.Value > now
                ? existing.ExpiresAt.Value
                : now;
            expiresAt = baseTs + (long)req.AddDays.Value * 86400L;
        }

        string hwid = req.Hwid is not null ? req.Hwid.Trim() : existing.Hwid;
        bool hwidLock = req.HwidLock ?? existing.HwidLock;
        bool banned = req.Banned ?? existing.Banned;
        string banReason = req.BanReason ?? existing.BanReason;
        string note = req.Note ?? existing.Note;

        using var conn = OpenConnection();
        Execute(conn, @"
            UPDATE auth_users SET
                password_hash = @p,
                role = @role,
                expires_at = @exp,
                hwid = @hwid,
                hwid_lock = @hwid_lock,
                banned = @banned,
                ban_reason = @reason,
                note = @note
            WHERE id = @id",
            ("@p", passwordHash),
            ("@role", role),
            ("@exp", (object?)expiresAt ?? DBNull.Value),
            ("@hwid", hwid),
            ("@hwid_lock", hwidLock ? 1 : 0),
            ("@banned", banned ? 1 : 0),
            ("@reason", banReason.Trim()),
            ("@note", note.Trim()),
            ("@id", id)
        );
        return GetUserById(id);
    }

    public bool ResetUserHwid(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "UPDATE auth_users SET hwid = '' WHERE id = @id", ("@id", id)) > 0;
    }

    public bool DeleteUser(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "DELETE FROM auth_users WHERE id = @id", ("@id", id)) > 0;
    }

    public void RecordUserLogin(long id, string hwid, string ip)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            UPDATE auth_users
            SET hwid = CASE WHEN hwid = '' AND @hwid <> '' THEN @hwid ELSE hwid END,
                last_login_at = @now,
                last_ip = @ip
            WHERE id = @id",
            ("@hwid", hwid),
            ("@now", now),
            ("@ip", ip),
            ("@id", id)
        );
    }

    public List<LicenseKey> GetKeys(string? search = null, long? appId = null)
    {
        using var conn = OpenConnection();
        bool hasSearch = !string.IsNullOrWhiteSpace(search);
        string sql = (appId.HasValue, hasSearch) switch
        {
            (true, true) => "SELECT * FROM license_keys WHERE app_id = @app_id AND (LOWER(license_key) LIKE @q OR LOWER(used_by) LIKE @q OR LOWER(note) LIKE @q) ORDER BY id DESC",
            (true, false) => "SELECT * FROM license_keys WHERE app_id = @app_id ORDER BY id DESC",
            (false, true) => "SELECT * FROM license_keys WHERE LOWER(license_key) LIKE @q OR LOWER(used_by) LIKE @q OR LOWER(note) LIKE @q ORDER BY id DESC",
            _ => "SELECT * FROM license_keys ORDER BY id DESC"
        };

        var parms = new List<(string, object)>();
        if (appId.HasValue) parms.Add(("@app_id", appId.Value));
        if (hasSearch) parms.Add(("@q", $"%{search!.Trim().ToLowerInvariant()}%"));

        using var cmd = CreateCommand(conn, sql, parms.ToArray());
        var list = new List<LicenseKey>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadKey(r));
        return list;
    }

    public LicenseKey? GetKeyById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM license_keys WHERE id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadKey(r) : null;
    }

    public LicenseKey? GetKeyByValue(string key, long appId = 1)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn,
            "SELECT * FROM license_keys WHERE app_id = @app_id AND LOWER(license_key) = LOWER(@k) LIMIT 1",
            ("@app_id", appId), ("@k", key.Trim()));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadKey(r) : null;
    }

    public List<LicenseKey> GenerateKeys(int count, string prefix, string role, int durationDays, bool hwidLock, string note, string? hwid = null, long appId = 1)
    {
        int clampedCount = Math.Clamp(count, 1, 100);
        string cleanRole = role.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "client";
        string cleanHwid = (hwid ?? "").Trim();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var created = new List<LicenseKey>(clampedCount);

        using var conn = OpenConnection();
        for (int i = 0; i < clampedCount; i++)
        {
            string key = SecurityHelper.GenerateLicenseKey(prefix);
            long id = ScalarLong(conn, @"
                INSERT INTO license_keys (license_key, role, duration_days, hwid, hwid_lock, used, used_by, used_at, expires_at, banned, note, created_at, app_id)
                VALUES (@k, @role, @days, @hwid, @hwid_lock, 0, '', NULL, NULL, 0, @note, @now, @app_id)
                RETURNING id",
                ("@k", key),
                ("@role", cleanRole),
                ("@days", Math.Max(0, durationDays)),
                ("@hwid", cleanHwid),
                ("@hwid_lock", hwidLock ? 1 : 0),
                ("@note", (note ?? "").Trim()),
                ("@now", now),
                ("@app_id", appId)
            );
            created.Add(new LicenseKey(id, key, cleanRole, Math.Max(0, durationDays), cleanHwid, hwidLock, false, "", null, null, false, (note ?? "").Trim(), now, appId));
        }
        return created;
    }

    public void ActivateLicenseKey(long id, string usedBy, string hwid, long? expiresAt)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            UPDATE license_keys
            SET used = 1,
                used_by = CASE WHEN used_by = '' THEN @by ELSE used_by END,
                used_at = COALESCE(used_at, @now),
                expires_at = COALESCE(expires_at, @exp),
                hwid = CASE WHEN hwid = '' AND @hwid <> '' THEN @hwid ELSE hwid END
            WHERE id = @id",
            ("@by", usedBy),
            ("@now", now),
            ("@exp", (object?)expiresAt ?? DBNull.Value),
            ("@hwid", hwid),
            ("@id", id)
        );
    }

    public bool ResetKeyHwid(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "UPDATE license_keys SET hwid = '' WHERE id = @id", ("@id", id)) > 0;
    }

    public bool SetKeyBanned(long id, bool banned)
    {
        using var conn = OpenConnection();
        return Execute(conn, "UPDATE license_keys SET banned = @b WHERE id = @id", ("@b", banned ? 1 : 0), ("@id", id)) > 0;
    }

    public bool DeleteKey(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "DELETE FROM license_keys WHERE id = @id", ("@id", id)) > 0;
    }

    public List<HwidEntry> GetHwidEntries(string? search = null, long? appId = null)
    {
        using var conn = OpenConnection();
        bool hasSearch = !string.IsNullOrWhiteSpace(search);
        string sql = (appId.HasValue, hasSearch) switch
        {
            (true, true) => "SELECT * FROM hwid_entries WHERE app_id = @app_id AND (LOWER(hwid) LIKE @q OR LOWER(note) LIKE @q) ORDER BY id DESC",
            (true, false) => "SELECT * FROM hwid_entries WHERE app_id = @app_id ORDER BY id DESC",
            (false, true) => "SELECT * FROM hwid_entries WHERE LOWER(hwid) LIKE @q OR LOWER(note) LIKE @q ORDER BY id DESC",
            _ => "SELECT * FROM hwid_entries ORDER BY id DESC"
        };

        var parms = new List<(string, object)>();
        if (appId.HasValue) parms.Add(("@app_id", appId.Value));
        if (hasSearch) parms.Add(("@q", $"%{search!.Trim().ToLowerInvariant()}%"));

        using var cmd = CreateCommand(conn, sql, parms.ToArray());
        var list = new List<HwidEntry>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadHwidEntry(r));
        return list;
    }

    public HwidEntry? GetHwidEntryByValue(string hwid, long appId = 1)
    {
        if (string.IsNullOrWhiteSpace(hwid)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn,
            "SELECT * FROM hwid_entries WHERE app_id = @app_id AND LOWER(hwid) = LOWER(@h) LIMIT 1",
            ("@app_id", appId), ("@h", hwid.Trim()));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadHwidEntry(r) : null;
    }

    public HwidEntry? GetHwidEntryById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM hwid_entries WHERE id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadHwidEntry(r) : null;
    }

    public HwidEntry CreateHwidEntry(string hwid, string role, int durationDays, string note, long appId = 1)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long? expiresAt = durationDays <= 0 ? null : now + (long)durationDays * 86400L;
        string cleanRole = role.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "client";

        long id = ScalarLong(conn, @"
            INSERT INTO hwid_entries (hwid, role, expires_at, banned, ban_reason, note, last_login_at, last_ip, created_at, app_id)
            VALUES (@h, @role, @exp, 0, '', @note, NULL, '', @now, @app_id)
            RETURNING id",
            ("@h", hwid.Trim()),
            ("@role", cleanRole),
            ("@exp", (object?)expiresAt ?? DBNull.Value),
            ("@note", (note ?? "").Trim()),
            ("@now", now),
            ("@app_id", appId)
        );
        return GetHwidEntryById(id)!;
    }

    public HwidEntry? UpdateHwidEntry(long id, UpdateHwidRequest req)
    {
        var existing = GetHwidEntryById(id);
        if (existing is null) return null;

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string hwid = !string.IsNullOrWhiteSpace(req.Hwid) ? req.Hwid.Trim() : existing.Hwid;
        string role = !string.IsNullOrWhiteSpace(req.Role)
            ? (req.Role.Equals("admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "client")
            : existing.Role;

        long? expiresAt = existing.ExpiresAt;
        if (req.MakeLifetime == true)
        {
            expiresAt = null;
        }
        else if (req.ExpiresAt.HasValue)
        {
            expiresAt = req.ExpiresAt.Value;
        }
        else if (req.AddDays.HasValue && req.AddDays.Value != 0)
        {
            long baseTs = existing.ExpiresAt.HasValue && existing.ExpiresAt.Value > now
                ? existing.ExpiresAt.Value
                : now;
            expiresAt = baseTs + (long)req.AddDays.Value * 86400L;
        }

        bool banned = req.Banned ?? existing.Banned;
        string banReason = req.BanReason ?? existing.BanReason;
        string note = req.Note ?? existing.Note;
        bool shadowBanned = req.ShadowBanned ?? existing.ShadowBanned;
        bool resetProof = req.ResetProof == true || !string.Equals(hwid, existing.Hwid, StringComparison.OrdinalIgnoreCase);

        using var conn = OpenConnection();
        Execute(conn, @"
            UPDATE hwid_entries SET
                hwid = @h,
                role = @role,
                expires_at = @exp,
                banned = @banned,
                ban_reason = @reason,
                note = @note,
                shadow_banned = @sb,
                hw_proof = CASE WHEN @rst = 1 THEN '' ELSE hw_proof END
            WHERE id = @id",
            ("@h", hwid),
            ("@role", role),
            ("@exp", (object?)expiresAt ?? DBNull.Value),
            ("@banned", banned ? 1 : 0),
            ("@reason", banReason.Trim()),
            ("@note", note.Trim()),
            ("@sb", shadowBanned ? 1 : 0),
            ("@rst", resetProof ? 1 : 0),
            ("@id", id)
        );
        if (req.ResetDevice == true)
            Execute(conn, "DELETE FROM auth_devices WHERE LOWER(hwid) = LOWER(@h)", ("@h", existing.Hwid));
        return GetHwidEntryById(id);
    }

    public void BindHwidProofIfEmpty(long id, string hwProof)
    {
        if (string.IsNullOrWhiteSpace(hwProof)) return;
        using var conn = OpenConnection();
        Execute(conn,
            "UPDATE hwid_entries SET hw_proof = @p WHERE id = @id AND (hw_proof IS NULL OR hw_proof = '')",
            ("@p", hwProof.Trim()), ("@id", id));
    }

    public bool DeleteHwidEntry(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "DELETE FROM hwid_entries WHERE id = @id", ("@id", id)) > 0;
    }

    public void RecordHwidLogin(long id, string ip)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, "UPDATE hwid_entries SET last_login_at = @now, last_ip = @ip WHERE id = @id",
            ("@now", now), ("@ip", ip), ("@id", id));
    }

    public List<BlockedHwid> GetBlockedHwids(string? search = null)
    {
        using var conn = OpenConnection();
        string sql = string.IsNullOrWhiteSpace(search)
            ? "SELECT * FROM blocked_hwids ORDER BY last_attempt_at DESC, id DESC"
            : "SELECT * FROM blocked_hwids WHERE LOWER(hwid) LIKE @q OR LOWER(reason) LIKE @q OR LOWER(attempted_user) LIKE @q OR LOWER(last_ip) LIKE @q ORDER BY last_attempt_at DESC, id DESC";

        using var cmd = string.IsNullOrWhiteSpace(search)
            ? CreateCommand(conn, sql)
            : CreateCommand(conn, sql, ("@q", $"%{search.Trim().ToLowerInvariant()}%"));

        var list = new List<BlockedHwid>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadBlockedHwid(r));
        return list;
    }

    public BlockedHwid? GetBlockedHwidByValue(string hwid)
    {
        if (string.IsNullOrWhiteSpace(hwid)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM blocked_hwids WHERE LOWER(hwid) = LOWER(@h) LIMIT 1", ("@h", hwid.Trim()));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadBlockedHwid(r) : null;
    }

    public BlockedHwid? GetBlockedHwidById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM blocked_hwids WHERE id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadBlockedHwid(r) : null;
    }

    public void BlockHwid(string hwid, string reason, string attemptedUser, string ip)
    {
        string cleanHwid = (hwid ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cleanHwid)) return;

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string cleanReason = string.IsNullOrWhiteSpace(reason) ? "Unauthorized HWID" : reason.Trim();
        string cleanUser = (attemptedUser ?? "").Trim();
        string cleanIp = (ip ?? "").Trim();

        using var conn = OpenConnection();
        Execute(conn, "UPDATE auth_sessions SET revoked = 1 WHERE LOWER(hwid) = LOWER(@h)", ("@h", cleanHwid));

        int updated = Execute(conn, @"
            UPDATE blocked_hwids SET
                reason = @reason,
                attempted_user = CASE WHEN @user <> '' THEN @user ELSE attempted_user END,
                last_ip = CASE WHEN @ip <> '' THEN @ip ELSE last_ip END,
                attempt_count = attempt_count + 1,
                last_attempt_at = @now
            WHERE LOWER(hwid) = LOWER(@h)",
            ("@h", cleanHwid),
            ("@reason", cleanReason),
            ("@user", cleanUser),
            ("@ip", cleanIp),
            ("@now", now)
        );
        if (updated > 0) return;

        try
        {
            Execute(conn, @"
                INSERT INTO blocked_hwids (hwid, reason, attempted_user, last_ip, attempt_count, blocked_at, last_attempt_at)
                VALUES (@h, @reason, @user, @ip, 1, @now, @now)",
                ("@h", cleanHwid),
                ("@reason", cleanReason),
                ("@user", cleanUser),
                ("@ip", cleanIp),
                ("@now", now)
            );
        }
        catch
        {
            Execute(conn, @"
                UPDATE blocked_hwids SET
                    reason = @reason,
                    attempted_user = CASE WHEN @user <> '' THEN @user ELSE attempted_user END,
                    last_ip = CASE WHEN @ip <> '' THEN @ip ELSE last_ip END,
                    attempt_count = attempt_count + 1,
                    last_attempt_at = @now
                WHERE LOWER(hwid) = LOWER(@h)",
                ("@h", cleanHwid),
                ("@reason", cleanReason),
                ("@user", cleanUser),
                ("@ip", cleanIp),
                ("@now", now)
            );
        }
    }

    public BlockedHwid? UnblockHwid(long id, bool appendToWhitelist = false, long appId = 1)
    {
        var existing = GetBlockedHwidById(id);
        if (existing is null) return null;

        using var conn = OpenConnection();
        Execute(conn, "DELETE FROM blocked_hwids WHERE id = @id", ("@id", id));

        // Clear any banned flag if the HWID also had an entry in hwid_entries.
        Execute(conn, "UPDATE hwid_entries SET banned = 0, ban_reason = '' WHERE LOWER(hwid) = LOWER(@h) AND banned = 1",
            ("@h", existing.Hwid));

        if (appendToWhitelist && GetHwidEntryByValue(existing.Hwid, appId) is null)
        {
            string note = string.IsNullOrWhiteSpace(existing.AttemptedUser)
                ? "Unblocked via Admin"
                : $"Unblocked ({existing.AttemptedUser})";
            CreateHwidEntry(existing.Hwid, "client", 30, note, appId);
        }

        return existing;
    }

    public void CreateSession(string sessionId, string subject, string role, string hwid, long issuedAt, long expiresAt, string ip, string hwProof = "", string manifestHash = "", long appId = 1)
    {
        using var conn = OpenConnection();
        Execute(conn, "DELETE FROM auth_sessions WHERE expires_at < @old OR revoked = 1", ("@old", issuedAt - 86400));
        Execute(conn, @"
            INSERT INTO auth_sessions (session_id, subject, role, hwid, issued_at, expires_at, revoked, last_seen_at, last_ip, hw_proof, manifest_hash, app_id)
            VALUES (@sid, @sub, @role, @h, @iat, @exp, 0, @iat, @ip, @hp, @mh, @app_id)",
            ("@sid", sessionId),
            ("@sub", subject ?? ""),
            ("@role", role ?? "client"),
            ("@h", hwid ?? ""),
            ("@iat", issuedAt),
            ("@exp", expiresAt),
            ("@ip", ip ?? ""),
            ("@hp", hwProof ?? ""),
            ("@mh", manifestHash ?? ""),
            ("@app_id", appId)
        );
    }

    public AuthSession? GetSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM auth_sessions WHERE session_id = @sid LIMIT 1", ("@sid", sessionId.Trim()));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        int hpOrd = r.GetOrdinal("hw_proof");
        int mhOrd = r.GetOrdinal("manifest_hash");
        int appOrd = r.GetOrdinal("app_id");
        return new AuthSession(
            r.GetString(r.GetOrdinal("session_id")),
            r.GetString(r.GetOrdinal("subject")),
            r.GetString(r.GetOrdinal("role")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetInt64(r.GetOrdinal("issued_at")),
            r.GetInt64(r.GetOrdinal("expires_at")),
            r.GetInt32(r.GetOrdinal("revoked")) == 1,
            r.GetInt64(r.GetOrdinal("last_seen_at")),
            r.GetString(r.GetOrdinal("last_ip")),
            r.IsDBNull(hpOrd) ? "" : r.GetString(hpOrd),
            r.IsDBNull(mhOrd) ? "" : r.GetString(mhOrd),
            r.IsDBNull(appOrd) ? 1 : r.GetInt64(appOrd)
        );
    }

    // -----------------------------------------------------------------------
    // Custom Client Applications & Reseller Accounts
    // -----------------------------------------------------------------------

    public List<CustomApp> GetCustomApps()
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM custom_apps ORDER BY is_default DESC, id ASC");
        var list = new List<CustomApp>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadCustomApp(r));
        return list;
    }

    public CustomApp? GetCustomAppById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM custom_apps WHERE id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadCustomApp(r) : null;
    }

    public CustomApp? ResolveCustomApp(string? appName, string? ownerId)
    {
        string cleanName = (appName ?? "").Trim();
        string cleanOwner = (ownerId ?? "").Trim();
        if (string.IsNullOrEmpty(cleanName) || string.IsNullOrEmpty(cleanOwner)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn,
            "SELECT * FROM custom_apps WHERE app_name = @n AND owner_id = @o LIMIT 1",
            ("@n", cleanName), ("@o", cleanOwner));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadCustomApp(r) : null;
    }

    public CustomApp CreateCustomApp(string appName, string version, string discordWebhook)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string ownerId = SecurityHelper.GenerateShortId(10);
        string appSecret = SecurityHelper.GenerateHexSecret(24);
        string ver = string.IsNullOrWhiteSpace(version) ? "1.0" : version.Trim();
        long id = ScalarLong(conn, @"
            INSERT INTO custom_apps (app_name, owner_id, app_secret, version, maintenance_mode, maintenance_message, discord_webhook, is_default, created_at)
            VALUES (@n, @o, @s, @v, 0, 'Application is under maintenance.', @dw, 0, @now)
            RETURNING id",
            ("@n", appName.Trim()), ("@o", ownerId), ("@s", appSecret),
            ("@v", ver), ("@dw", (discordWebhook ?? "").Trim()), ("@now", now));
        return GetCustomAppById(id)!;
    }

    public CustomApp? UpdateCustomApp(long id, UpdateAppRequest req)
    {
        var existing = GetCustomAppById(id);
        if (existing is null) return null;
        using var conn = OpenConnection();
        string appName = string.IsNullOrWhiteSpace(req.AppName) ? existing.AppName : req.AppName.Trim();
        string version = string.IsNullOrWhiteSpace(req.Version) ? existing.Version : req.Version.Trim();
        bool maint = req.MaintenanceMode ?? existing.MaintenanceMode;
        string maintMsg = req.MaintenanceMessage ?? existing.MaintenanceMessage;
        string webhook = req.DiscordWebhook ?? existing.DiscordWebhook;

        Execute(conn, @"
            UPDATE custom_apps SET
                app_name = @n, version = @v, maintenance_mode = @m, maintenance_message = @mm, discord_webhook = @dw
            WHERE id = @id",
            ("@n", appName), ("@v", version), ("@m", maint ? 1 : 0),
            ("@mm", maintMsg.Trim()), ("@dw", webhook.Trim()), ("@id", id));

        if (existing.IsDefault)
        {
            Execute(conn, @"
                UPDATE app_settings SET app_name = @n, version = @v, maintenance_mode = @m, maintenance_message = @mm, discord_webhook = @dw WHERE id = 1",
                ("@n", appName), ("@v", version), ("@m", maint ? 1 : 0),
                ("@mm", maintMsg.Trim()), ("@dw", webhook.Trim()));
            _cachedSettings = ReadSettingsFromDb(conn);
        }
        return GetCustomAppById(id);
    }

    public string? RegenerateCustomAppSecret(long id)
    {
        var existing = GetCustomAppById(id);
        if (existing is null) return null;
        using var conn = OpenConnection();
        string newSecret = SecurityHelper.GenerateHexSecret(24);
        Execute(conn, "UPDATE custom_apps SET app_secret = @s WHERE id = @id", ("@s", newSecret), ("@id", id));
        if (existing.IsDefault)
        {
            Execute(conn, "UPDATE app_settings SET app_secret = @s WHERE id = 1", ("@s", newSecret));
            _cachedSettings = ReadSettingsFromDb(conn);
        }
        return newSecret;
    }

    public bool DeleteCustomApp(long id)
    {
        var existing = GetCustomAppById(id);
        if (existing is null || existing.IsDefault) return false;
        using var conn = OpenConnection();
        Execute(conn, "DELETE FROM auth_users WHERE app_id = @id", ("@id", id));
        Execute(conn, "DELETE FROM license_keys WHERE app_id = @id", ("@id", id));
        Execute(conn, "DELETE FROM hwid_entries WHERE app_id = @id", ("@id", id));
        Execute(conn, "DELETE FROM auth_sessions WHERE app_id = @id", ("@id", id));
        Execute(conn, "DELETE FROM resellers WHERE app_id = @id", ("@id", id));
        return Execute(conn, "DELETE FROM custom_apps WHERE id = @id AND is_default = 0", ("@id", id)) > 0;
    }

    public List<ResellerAccount> GetResellers()
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, @"
            SELECT r.*, COALESCE(a.app_name, 'Default') AS app_name
            FROM resellers r
            LEFT JOIN custom_apps a ON a.id = r.app_id
            ORDER BY r.id DESC");
        var list = new List<ResellerAccount>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadReseller(r));
        return list;
    }

    public ResellerAccount? GetResellerById(long id)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, @"
            SELECT r.*, COALESCE(a.app_name, 'Default') AS app_name
            FROM resellers r
            LEFT JOIN custom_apps a ON a.id = r.app_id
            WHERE r.id = @id LIMIT 1", ("@id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadReseller(r) : null;
    }

    public ResellerAccount? GetResellerByUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, @"
            SELECT r.*, COALESCE(a.app_name, 'Default') AS app_name
            FROM resellers r
            LEFT JOIN custom_apps a ON a.id = r.app_id
            WHERE LOWER(r.username) = LOWER(@u) LIMIT 1", ("@u", username.Trim()));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadReseller(r) : null;
    }

    public ResellerAccount CreateReseller(string username, string password, long appId, string note)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long id = ScalarLong(conn, @"
            INSERT INTO resellers (username, password_hash, app_id, banned, note, created_at)
            VALUES (@u, @p, @app_id, 0, @note, @now)
            RETURNING id",
            ("@u", username.Trim()),
            ("@p", SecurityHelper.HashPassword(password)),
            ("@app_id", appId),
            ("@note", (note ?? "").Trim()),
            ("@now", now));
        return GetResellerById(id)!;
    }

    public ResellerAccount? UpdateReseller(long id, UpdateResellerRequest req)
    {
        var existing = GetResellerById(id);
        if (existing is null) return null;
        using var conn = OpenConnection();
        string passHash = string.IsNullOrWhiteSpace(req.Password)
            ? existing.PasswordHash
            : SecurityHelper.HashPassword(req.Password);
        long appId = req.AppId ?? existing.AppId;
        bool banned = req.Banned ?? existing.Banned;
        string note = req.Note ?? existing.Note;
        Execute(conn, @"
            UPDATE resellers SET password_hash = @p, app_id = @app_id, banned = @b, note = @note WHERE id = @id",
            ("@p", passHash), ("@app_id", appId), ("@b", banned ? 1 : 0), ("@note", note.Trim()), ("@id", id));
        return GetResellerById(id);
    }

    public bool DeleteReseller(long id)
    {
        using var conn = OpenConnection();
        return Execute(conn, "DELETE FROM resellers WHERE id = @id", ("@id", id)) > 0;
    }

    public void UpdateSessionManifestHash(string sessionId, string manifestHash)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return;
        using var conn = OpenConnection();
        Execute(conn, "UPDATE auth_sessions SET manifest_hash = @mh WHERE session_id = @sid",
            ("@mh", manifestHash ?? ""), ("@sid", sessionId.Trim()));
    }

    public void CreateChallenge(string challenge, long expiresAt)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, "DELETE FROM auth_challenges WHERE expires_at < @now", ("@now", now));
        Execute(conn, "INSERT INTO auth_challenges (challenge, expires_at) VALUES (@c, @exp)",
            ("@c", challenge), ("@exp", expiresAt));
    }

    public bool ConsumeChallenge(string challenge)
    {
        if (string.IsNullOrWhiteSpace(challenge)) return false;
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var cmd = CreateCommand(conn, "SELECT expires_at FROM auth_challenges WHERE challenge = @c LIMIT 1", ("@c", challenge.Trim()));
        object? val = cmd.ExecuteScalar();
        if (val is null || val == DBNull.Value) return false;
        long exp = Convert.ToInt64(val);
        Execute(conn, "DELETE FROM auth_challenges WHERE challenge = @c", ("@c", challenge.Trim()));
        return exp >= now;
    }

    public DeviceKey? GetDeviceByHwid(string hwid)
    {
        if (string.IsNullOrWhiteSpace(hwid)) return null;
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM auth_devices WHERE LOWER(hwid) = LOWER(@h) LIMIT 1", ("@h", hwid.Trim()));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new DeviceKey(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetString(r.GetOrdinal("device_pub")),
            r.GetString(r.GetOrdinal("assurance")),
            r.GetInt64(r.GetOrdinal("created_at")),
            r.GetInt64(r.GetOrdinal("last_seen_at")),
            r.GetInt32(r.GetOrdinal("revoked")) == 1
        );
    }

    public void BindDeviceKey(string hwid, string devicePub, string assurance)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var conn = OpenConnection();
        int updated = Execute(conn,
            "UPDATE auth_devices SET device_pub = @p, assurance = @a, last_seen_at = @now, revoked = 0 WHERE LOWER(hwid) = LOWER(@h)",
            ("@p", devicePub), ("@a", assurance), ("@now", now), ("@h", hwid.Trim()));
        if (updated > 0) return;
        Execute(conn, @"
            INSERT INTO auth_devices (hwid, device_pub, assurance, created_at, last_seen_at, revoked)
            VALUES (@h, @p, @a, @now, @now, 0)",
            ("@h", hwid.Trim()), ("@p", devicePub), ("@a", assurance), ("@now", now));
    }

    public void TouchDeviceLastSeen(long id)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var conn = OpenConnection();
        Execute(conn, "UPDATE auth_devices SET last_seen_at = @now WHERE id = @id", ("@now", now), ("@id", id));
    }

    public void AddTamperEvent(string hwidHash, string sessionId, string reason, int detailCode, string ip)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var conn = OpenConnection();
        Execute(conn, @"
            INSERT INTO tamper_events (hwid_hash, session_id, reason, detail_code, ip, created_at)
            VALUES (@hh, @sid, @r, @dc, @ip, @now)",
            ("@hh", hwidHash), ("@sid", sessionId ?? ""), ("@r", reason ?? ""), ("@dc", detailCode), ("@ip", ip ?? ""), ("@now", now));
    }

    public List<TamperEvent> GetTamperEvents(int limit = 100)
    {
        using var conn = OpenConnection();
        using var cmd = CreateCommand(conn, "SELECT * FROM tamper_events ORDER BY id DESC LIMIT @lim", ("@lim", Math.Clamp(limit, 1, 500)));
        var list = new List<TamperEvent>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new TamperEvent(
                r.GetInt64(r.GetOrdinal("id")),
                r.GetString(r.GetOrdinal("hwid_hash")),
                r.GetString(r.GetOrdinal("session_id")),
                r.GetString(r.GetOrdinal("reason")),
                r.GetInt32(r.GetOrdinal("detail_code")),
                r.GetString(r.GetOrdinal("ip")),
                r.GetInt64(r.GetOrdinal("created_at"))
            ));
        }
        return list;
    }

    public void AddWatermark(int slotId, string subject, string hwid, string sessionId, string canaryHex, string elfSha256)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var conn = OpenConnection();
        Execute(conn, @"
            INSERT INTO so_watermarks (slot_id, subject, hwid, session_id, canary, elf_sha256, created_at)
            VALUES (@sl, @sub, @h, @sid, @c, @sha, @now)",
            ("@sl", slotId), ("@sub", subject ?? ""), ("@h", hwid ?? ""), ("@sid", sessionId ?? ""),
            ("@c", canaryHex), ("@sha", elfSha256 ?? ""), ("@now", now));
    }

    public List<SoWatermark> LookupWatermarks(string? query = null)
    {
        using var conn = OpenConnection();
        string sql = string.IsNullOrWhiteSpace(query)
            ? "SELECT * FROM so_watermarks ORDER BY id DESC LIMIT 100"
            : "SELECT * FROM so_watermarks WHERE LOWER(canary) LIKE @q OR LOWER(elf_sha256) LIKE @q OR LOWER(hwid) LIKE @q OR LOWER(subject) LIKE @q ORDER BY id DESC LIMIT 100";
        using var cmd = string.IsNullOrWhiteSpace(query)
            ? CreateCommand(conn, sql)
            : CreateCommand(conn, sql, ("@q", $"%{query.Trim().ToLowerInvariant()}%"));
        var list = new List<SoWatermark>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new SoWatermark(
                r.GetInt64(r.GetOrdinal("id")),
                r.GetInt32(r.GetOrdinal("slot_id")),
                r.GetString(r.GetOrdinal("subject")),
                r.GetString(r.GetOrdinal("hwid")),
                r.GetString(r.GetOrdinal("session_id")),
                r.GetString(r.GetOrdinal("canary")),
                r.GetString(r.GetOrdinal("elf_sha256")),
                r.GetInt64(r.GetOrdinal("created_at"))
            ));
        }
        return list;
    }

    public bool RefreshSession(string sessionId, long now, long newExpiresAt, string ip)
    {
        using var conn = OpenConnection();
        return Execute(conn,
            "UPDATE auth_sessions SET expires_at = @exp, last_seen_at = @now, last_ip = @ip WHERE session_id = @sid AND revoked = 0",
            ("@exp", newExpiresAt), ("@now", now), ("@ip", ip ?? ""), ("@sid", sessionId)) > 0;
    }

    public void RevokeSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return;
        using var conn = OpenConnection();
        Execute(conn, "UPDATE auth_sessions SET revoked = 1 WHERE session_id = @sid", ("@sid", sessionId.Trim()));
    }

    public void AddLog(string username, string action, bool success, string message, string ip, string hwid, long appId = 1)
    {
        using var conn = OpenConnection();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Execute(conn, @"
            INSERT INTO auth_logs (app_id, username, action, success, message, ip, hwid, created_at)
            VALUES (@aid, @u, @a, @s, @m, @ip, @hwid, @now)",
            ("@aid", appId),
            ("@u", username),
            ("@a", action),
            ("@s", success ? 1 : 0),
            ("@m", message),
            ("@ip", ip),
            ("@hwid", hwid),
            ("@now", now)
        );
    }

    public List<AuthLog> GetLogs(int limit = 100, long? appId = null)
    {
        using var conn = OpenConnection();
        string sql = appId.HasValue
            ? "SELECT * FROM auth_logs WHERE app_id = @aid ORDER BY id DESC LIMIT @lim"
            : "SELECT * FROM auth_logs ORDER BY id DESC LIMIT @lim";
        using var cmd = appId.HasValue
            ? CreateCommand(conn, sql, ("@aid", appId.Value), ("@lim", Math.Clamp(limit, 1, 500)))
            : CreateCommand(conn, sql, ("@lim", Math.Clamp(limit, 1, 500)));
        var list = new List<AuthLog>();
        using var r = cmd.ExecuteReader();
        int appOrd = -1;
        try { appOrd = r.GetOrdinal("app_id"); } catch { }
        while (r.Read())
        {
            list.Add(new AuthLog(
                r.GetInt64(r.GetOrdinal("id")),
                r.GetString(r.GetOrdinal("username")),
                r.GetString(r.GetOrdinal("action")),
                r.GetInt32(r.GetOrdinal("success")) == 1,
                r.GetString(r.GetOrdinal("message")),
                r.GetString(r.GetOrdinal("ip")),
                r.GetString(r.GetOrdinal("hwid")),
                r.GetInt64(r.GetOrdinal("created_at")),
                appOrd >= 0 && !r.IsDBNull(appOrd) ? r.GetInt64(appOrd) : 1L
            ));
        }
        return list;
    }

    public void ClearLogs()
    {
        using var conn = OpenConnection();
        Execute(conn, "DELETE FROM auth_logs");
    }

    private static CustomApp ReadCustomApp(DbDataReader r)
    {
        return new CustomApp(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("app_name")),
            r.GetString(r.GetOrdinal("owner_id")),
            r.GetString(r.GetOrdinal("app_secret")),
            r.GetString(r.GetOrdinal("version")),
            r.GetInt32(r.GetOrdinal("maintenance_mode")) == 1,
            r.GetString(r.GetOrdinal("maintenance_message")),
            r.GetString(r.GetOrdinal("discord_webhook")),
            r.GetInt32(r.GetOrdinal("is_default")) == 1,
            r.GetInt64(r.GetOrdinal("created_at"))
        );
    }

    private static ResellerAccount ReadReseller(DbDataReader r)
    {
        int appNameOrd = r.GetOrdinal("app_name");
        int passOrd = r.GetOrdinal("password_hash");
        int appIdOrd = r.GetOrdinal("app_id");
        int bannedOrd = r.GetOrdinal("banned");
        int noteOrd = r.GetOrdinal("note");
        int createdOrd = r.GetOrdinal("created_at");
        bool isBanned = !r.IsDBNull(bannedOrd) && (r.GetValue(bannedOrd) is bool b ? b : Convert.ToInt64(r.GetValue(bannedOrd)) != 0);
        return new ResellerAccount(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("username")),
            r.IsDBNull(passOrd) ? "" : r.GetString(passOrd),
            r.IsDBNull(appIdOrd) ? 1L : Convert.ToInt64(r.GetValue(appIdOrd)),
            r.IsDBNull(appNameOrd) ? "" : r.GetString(appNameOrd),
            isBanned,
            r.IsDBNull(noteOrd) ? "" : r.GetString(noteOrd),
            r.IsDBNull(createdOrd) ? 0L : Convert.ToInt64(r.GetValue(createdOrd))
        );
    }

    private static AuthUser ReadUser(DbDataReader r)
    {
        int expOrd = r.GetOrdinal("expires_at");
        int lastOrd = r.GetOrdinal("last_login_at");
        int appOrd = r.GetOrdinal("app_id");
        return new AuthUser(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("username")),
            r.GetString(r.GetOrdinal("password_hash")),
            r.GetString(r.GetOrdinal("role")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetInt32(r.GetOrdinal("hwid_lock")) == 1,
            r.IsDBNull(expOrd) ? null : r.GetInt64(expOrd),
            r.GetInt32(r.GetOrdinal("banned")) == 1,
            r.GetString(r.GetOrdinal("ban_reason")),
            r.GetString(r.GetOrdinal("note")),
            r.IsDBNull(lastOrd) ? null : r.GetInt64(lastOrd),
            r.GetString(r.GetOrdinal("last_ip")),
            r.GetInt64(r.GetOrdinal("created_at")),
            r.IsDBNull(appOrd) ? 1 : r.GetInt64(appOrd)
        );
    }

    private static LicenseKey ReadKey(DbDataReader r)
    {
        int usedAtOrd = r.GetOrdinal("used_at");
        int expOrd = r.GetOrdinal("expires_at");
        int appOrd = r.GetOrdinal("app_id");
        return new LicenseKey(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("license_key")),
            r.GetString(r.GetOrdinal("role")),
            r.GetInt32(r.GetOrdinal("duration_days")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetInt32(r.GetOrdinal("hwid_lock")) == 1,
            r.GetInt32(r.GetOrdinal("used")) == 1,
            r.GetString(r.GetOrdinal("used_by")),
            r.IsDBNull(usedAtOrd) ? null : r.GetInt64(usedAtOrd),
            r.IsDBNull(expOrd) ? null : r.GetInt64(expOrd),
            r.GetInt32(r.GetOrdinal("banned")) == 1,
            r.GetString(r.GetOrdinal("note")),
            r.GetInt64(r.GetOrdinal("created_at")),
            r.IsDBNull(appOrd) ? 1 : r.GetInt64(appOrd)
        );
    }

    private static HwidEntry ReadHwidEntry(DbDataReader r)
    {
        int expOrd = r.GetOrdinal("expires_at");
        int lastOrd = r.GetOrdinal("last_login_at");
        int hpOrd = r.GetOrdinal("hw_proof");
        int sbOrd = r.GetOrdinal("shadow_banned");
        int appOrd = r.GetOrdinal("app_id");
        return new HwidEntry(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetString(r.GetOrdinal("role")),
            r.IsDBNull(expOrd) ? null : r.GetInt64(expOrd),
            r.GetInt32(r.GetOrdinal("banned")) == 1,
            r.GetString(r.GetOrdinal("ban_reason")),
            r.GetString(r.GetOrdinal("note")),
            r.IsDBNull(lastOrd) ? null : r.GetInt64(lastOrd),
            r.GetString(r.GetOrdinal("last_ip")),
            r.GetInt64(r.GetOrdinal("created_at")),
            r.IsDBNull(hpOrd) ? "" : r.GetString(hpOrd),
            r.GetInt32(sbOrd) == 1,
            r.IsDBNull(appOrd) ? 1 : r.GetInt64(appOrd)
        );
    }

    private static BlockedHwid ReadBlockedHwid(DbDataReader r)
    {
        return new BlockedHwid(
            r.GetInt64(r.GetOrdinal("id")),
            r.GetString(r.GetOrdinal("hwid")),
            r.GetString(r.GetOrdinal("reason")),
            r.GetString(r.GetOrdinal("attempted_user")),
            r.GetString(r.GetOrdinal("last_ip")),
            r.GetInt32(r.GetOrdinal("attempt_count")),
            r.GetInt64(r.GetOrdinal("blocked_at")),
            r.GetInt64(r.GetOrdinal("last_attempt_at"))
        );
    }

    private static DbCommand CreateCommand(DbConnection conn, string sql, params (string Name, object Value)[] parameters)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            var p = cmd.CreateParameter();
            p.ParameterName = name;
            p.Value = value ?? DBNull.Value;
            cmd.Parameters.Add(p);
        }
        return cmd;
    }

    private static int Execute(DbConnection conn, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = CreateCommand(conn, sql, parameters);
        return cmd.ExecuteNonQuery();
    }

    private static long ScalarLong(DbConnection conn, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = CreateCommand(conn, sql, parameters);
        object? val = cmd.ExecuteScalar();
        return Convert.ToInt64(val ?? 0L);
    }
}
