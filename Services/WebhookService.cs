using System.Text;
using System.Text.Json;

namespace ElysiumXAuth.Services;

public sealed class WebhookService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };

    public void SendLoginEvent(string? webhookUrl, string title, string username, string action, bool success, string detail, string ip, string hwid)
    {
        if (string.IsNullOrWhiteSpace(webhookUrl)) return;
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
                await Http.PostAsync(webhookUrl, content);
            }
            catch
            {
                // Ignore webhook failures so auth latency is never impacted.
            }
        });
    }
}
