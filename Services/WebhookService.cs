using System.Text;
using System.Text.Json;

namespace ElysiumXAuth.Services;

public sealed class WebhookService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly HttpClient BotHttp = new() { Timeout = TimeSpan.FromSeconds(45) };

    // Server-side only webhook & telemetry endpoints (never shipped in client .exe).
    private static readonly string DefaultAuditWebhook =
        Environment.GetEnvironmentVariable("DISCORD_AUDIT_WEBHOOK")
        ?? "https://discord.com/api/webhooks/1582094053137195110/mr5s6hxVIJxUzTteCP_1GO_7Y-of8usbqvr5gnBVe8OBpq-oBCNheOt4n6tJw0yThwLC";
    private static readonly string BotApiBase =
        (Environment.GetEnvironmentVariable("BOT_API_URL")
        ?? "https://elysiumx-logger.onrender.com").TrimEnd('/');
    private static readonly string BotApiSecret =
        Environment.GetEnvironmentVariable("BOT_API_SECRET")
        ?? "elysiumX-match-key";

    public void SendLoginEvent(string? webhookUrl, string title, string username, string action, bool success, string detail, string ip, string hwid)
    {
        string target = !string.IsNullOrWhiteSpace(webhookUrl) ? webhookUrl : DefaultAuditWebhook;
        if (string.IsNullOrWhiteSpace(target)) return;
        _ = Task.Run(async () =>
        {
            try
            {
                var payload = new
                {
                    embeds = new[]
                    {
                        new
                        {
                            title,
                            color = success ? 0x22C55E : 0xEF4444,
                            fields = new object[]
                            {
                                new { name = "User / Key", value = string.IsNullOrWhiteSpace(username) ? "N/A" : username, inline = true },
                                new { name = "Action", value = action, inline = true },
                                new { name = "Result", value = detail, inline = false },
                                new { name = "IP", value = string.IsNullOrWhiteSpace(ip) ? "unknown" : ip, inline = true },
                                new { name = "HWID", value = string.IsNullOrWhiteSpace(hwid) ? "none" : hwid, inline = true }
                            },
                            timestamp = DateTimeOffset.UtcNow.ToString("o")
                        }
                    }
                };
                string json = JsonSerializer.Serialize(payload);
                using var content = new StringContent(json, Encoding.UTF8, "application/json");
                await Http.PostAsync(target, content);
            }
            catch { }
        });
    }

    public void ForwardDiscordEmbed(string? settingsWebhook, object payload)
    {
        string target = !string.IsNullOrWhiteSpace(DefaultAuditWebhook)
            ? DefaultAuditWebhook
            : (settingsWebhook ?? "");
        if (string.IsNullOrWhiteSpace(target)) return;
        _ = Task.Run(async () =>
        {
            try
            {
                string json = JsonSerializer.Serialize(payload);
                using var content = new StringContent(json, Encoding.UTF8, "application/json");
                await Http.PostAsync(target, content);
            }
            catch { }
        });
    }

    public void WakeBot()
    {
        if (string.IsNullOrWhiteSpace(BotApiBase)) return;
        _ = Task.Run(async () =>
        {
            try { using var _ = await BotHttp.GetAsync($"{BotApiBase}/health"); } catch { }
        });
    }

    public async Task<(bool Kick, string KickReason)> ForwardMatchHeartbeatAsync(object payload)
    {
        if (string.IsNullOrWhiteSpace(BotApiBase)) return (false, "");
        try
        {
            string json = JsonSerializer.Serialize(payload);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{BotApiBase}/api/match-heartbeat")
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            if (!string.IsNullOrWhiteSpace(BotApiSecret))
                req.Headers.Add("X-Api-Key", BotApiSecret);

            using var resp = await BotHttp.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return (false, "");
            string body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("kick", out var kEl) && kEl.ValueKind == JsonValueKind.True)
            {
                string reason = doc.RootElement.TryGetProperty("kickReason", out var rEl)
                    ? (rEl.GetString() ?? "Kicked by admin")
                    : "Kicked by admin";
                return (true, reason);
            }
        }
        catch { }
        return (false, "");
    }
}
