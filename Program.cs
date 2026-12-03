// WARNING: INTENTIONALLY VULNERABLE. For security-scanner testing and training only.
// Never deploy this to a network you do not fully control.

using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using ICSharpCode.SharpZipLib.Zip;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;

var builder = WebApplication.CreateBuilder(args);

// VULN: CORS wide open, including credentials-style abuse via any origin
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()));

var app = builder.Build();

// VULN: detailed exceptions in all environments (information disclosure)
app.UseDeveloperExceptionPage();
app.UseCors();
app.UseStaticFiles();

// VULN: hardcoded secrets (CWE-798)
const string JwtSecret = "super-secret-signing-key-123";
const string AwsAccessKey = "AKIAIOSFODNN7EXAMPLE";
const string AwsSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const string DbPassword = "P@ssw0rd!";

const string ConnStr = "Data Source=app.db";

InitDb();

app.MapGet("/", () => Results.Content(
    "<h1>VulnerableApp</h1><p>See README.md for the list of endpoints.</p>", "text/html"));

// ---------- 1. SQL injection (CWE-89) ----------
app.MapGet("/api/users", (string name) =>
{
    using var conn = new SqliteConnection(ConnStr);
    conn.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT id, name, email FROM users WHERE name = '" + name + "'"; // VULN
    using var r = cmd.ExecuteReader();
    var rows = new List<object>();
    while (r.Read()) rows.Add(new { id = r.GetInt32(0), name = r.GetString(1), email = r.GetString(2) });
    return Results.Json(rows);
});

// ---------- 2. Reflected XSS (CWE-79) ----------
app.MapGet("/search", (string q) =>
    Results.Content($"<html><body>You searched for: {q}</body></html>", "text/html")); // VULN

// ---------- 3. OS command injection (CWE-78) ----------
app.MapGet("/api/ping", (string host) =>
{
    var psi = new ProcessStartInfo("/bin/sh", new[] { "-c", "ping -c 1 " + host }) // VULN
    {
        RedirectStandardOutput = true
    };
    using var p = Process.Start(psi)!;
    return Results.Text(p.StandardOutput.ReadToEnd());
});

// ---------- 4. Path traversal (CWE-22) ----------
app.MapGet("/api/download", (string file) =>
{
    var path = Path.Combine("uploads", file); // VULN: no canonicalisation or allow-list
    return File.Exists(path) ? Results.File(Path.GetFullPath(path)) : Results.NotFound();
});

// ---------- 5. Unrestricted file upload (CWE-434) ----------
app.MapPost("/api/upload", async (HttpRequest req) =>
{
    var form = await req.ReadFormAsync();
    var f = form.Files[0];
    var dest = Path.Combine("uploads", f.FileName); // VULN: user-controlled name, no type check
    await using var fs = File.Create(dest);
    await f.CopyToAsync(fs);
    return Results.Ok(new { saved = dest });
});

// ---------- 6. Zip slip (CWE-22) with vulnerable SharpZipLib ----------
app.MapPost("/api/unzip", async (HttpRequest req) =>
{
    using var zip = new ZipInputStream(req.Body);
    ZipEntry entry;
    while ((entry = zip.GetNextEntry()) != null)
    {
        var target = Path.Combine("uploads", entry.Name); // VULN: entry name not validated
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(target))!);
        if (entry.IsFile)
        {
            await using var o = File.Create(target);
            await zip.CopyToAsync(o);
        }
    }
    return Results.Ok();
});

// ---------- 7. Insecure deserialization (CWE-502) ----------
app.MapPost("/api/deserialize", async (HttpRequest req) =>
{
    using var sr = new StreamReader(req.Body);
    var body = await sr.ReadToEndAsync();
    var obj = JsonConvert.DeserializeObject(body, new JsonSerializerSettings
    {
        TypeNameHandling = TypeNameHandling.All // VULN: attacker-chosen types
    });
    return Results.Ok(obj?.GetType().FullName);
});

// ---------- 8. SSRF (CWE-918) ----------
app.MapGet("/api/fetch", async (string url) =>
{
    using var http = new HttpClient();
    var body = await http.GetStringAsync(url); // VULN: no allow-list, can hit metadata/internal hosts
    return Results.Text(body);
});

// ---------- 9. Open redirect (CWE-601) ----------
app.MapGet("/redirect", (string to) => Results.Redirect(to)); // VULN

// ---------- 10. XXE (CWE-611) ----------
app.MapPost("/api/xml", async (HttpRequest req) =>
{
    using var sr = new StreamReader(req.Body);
    var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() }; // VULN: external entities enabled
    doc.LoadXml(await sr.ReadToEndAsync());
    return Results.Text(doc.DocumentElement?.InnerText ?? "");
});

// ---------- 11. Weak hashing and crypto (CWE-327 / CWE-328) ----------
app.MapPost("/api/register", (string user, string password) =>
{
    var hash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(password))); // VULN: unsalted MD5
    using var conn = new SqliteConnection(ConnStr);
    conn.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "INSERT INTO accounts(username, password_hash) VALUES ($u, $h)";
    cmd.Parameters.AddWithValue("$u", user);
    cmd.Parameters.AddWithValue("$h", hash);
    cmd.ExecuteNonQuery();
    return Results.Ok();
});

app.MapGet("/api/encrypt", (string data) =>
{
    using var des = DES.Create(); // VULN: DES
    des.Key = Encoding.ASCII.GetBytes("12345678"); // VULN: hardcoded key
    des.IV = Encoding.ASCII.GetBytes("12345678");
    des.Mode = CipherMode.ECB; // VULN: ECB
    var bytes = Encoding.UTF8.GetBytes(data);
    return Results.Text(Convert.ToBase64String(des.CreateEncryptor().TransformFinalBlock(bytes, 0, bytes.Length)));
});

// ---------- 12. Predictable tokens (CWE-330) ----------
app.MapGet("/api/reset-token", () => Results.Text(new Random().Next(100000, 999999).ToString())); // VULN

// ---------- 13. JWT issues (CWE-347 / CWE-798) ----------
app.MapPost("/api/login", (string user, string password) =>
{
    // VULN: hardcoded admin credential, no lockout, token never expires
    if (user != "admin" || password != DbPassword) return Results.Unauthorized();
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(JwtSecret));
    var token = new JwtSecurityToken(
        claims: new[] { new System.Security.Claims.Claim("role", "admin") },
        signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));
    return Results.Text(new JwtSecurityTokenHandler().WriteToken(token));
});

app.MapGet("/api/admin", (HttpRequest req) =>
{
    var raw = req.Headers.Authorization.ToString().Replace("Bearer ", "");
    var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw); // VULN: signature never validated
    return jwt.Claims.Any(c => c.Type == "role" && c.Value == "admin")
        ? Results.Text("welcome admin") : Results.Forbid();
});

// ---------- 14. Sensitive data in logs and responses (CWE-532 / CWE-200) ----------
app.MapGet("/api/debug/config", () => Results.Json(new
{
    AwsAccessKey, AwsSecretKey, DbPassword, JwtSecret, // VULN
    Env = Environment.GetEnvironmentVariables()
}));

// ---------- 15. IDOR (CWE-639) ----------
app.MapGet("/api/accounts/{id:int}", (int id) =>
{
    // VULN: no authentication or ownership check
    using var conn = new SqliteConnection(ConnStr);
    conn.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT id, name, email FROM users WHERE id = $id";
    cmd.Parameters.AddWithValue("$id", id);
    using var r = cmd.ExecuteReader();
    return r.Read() ? Results.Json(new { id = r.GetInt32(0), name = r.GetString(1), email = r.GetString(2) })
                    : Results.NotFound();
});

// ---------- 16. ReDoS (CWE-1333) ----------
app.MapGet("/api/validate", (string input) =>
    Results.Ok(System.Text.RegularExpressions.Regex.IsMatch(input, "^(a+)+$"))); // VULN: catastrophic backtracking

app.Run();

static void InitDb()
{
    using var conn = new SqliteConnection("Data Source=app.db");
    conn.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = @"
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT);
        CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
        INSERT OR IGNORE INTO users(id, name, email) VALUES (1,'alice','alice@example.com'),(2,'bob','bob@example.com');";
    cmd.ExecuteNonQuery();
}
