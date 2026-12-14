using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://localhost:5000");
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 300_000_000);
builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = 300_000_000);

var gid = builder.Configuration["Google:ClientId"];
var gsec = builder.Configuration["Google:ClientSecret"];
bool google = !string.IsNullOrWhiteSpace(gid) && !string.IsNullOrWhiteSpace(gsec);

var auth = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "readstreak";
        o.ExpireTimeSpan = TimeSpan.FromDays(30);
        o.SlidingExpiration = true;
        o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
    });
if (google) auth.AddGoogle(o => { o.ClientId = gid!; o.ClientSecret = gsec!; });
builder.Services.AddAuthorization();
builder.Services.AddSingleton<Store>();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

static string Uid(ClaimsPrincipal u) => u.FindFirstValue(ClaimTypes.NameIdentifier)!;
static string Hash(string p, byte[] salt) =>
    Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(p, salt, 100_000, HashAlgorithmName.SHA256, 32));
static object Dto(Book b) => new { b.Id, b.Title, b.Pages, b.Read, b.Last, b.Ci };
static async Task SignIn(HttpContext c, User u)
{
    var id = new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.NameIdentifier, u.Id),
        new Claim(ClaimTypes.Email, u.Email)
    }, CookieAuthenticationDefaults.AuthenticationScheme);
    await c.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id),
        new AuthenticationProperties { IsPersistent = true });
}

// ---------- auth ----------
app.MapGet("/api/config", () => new { google });

app.MapPost("/api/register", async Task<IResult> (Creds b, Store s, HttpContext c) =>
{
    var email = (b.Email ?? "").Trim().ToLowerInvariant();
    if (!email.Contains('@') || (b.Password ?? "").Length < 6)
        return Results.BadRequest(new { error = "Введите email и пароль (минимум 6 символов)" });
    User u;
    lock (s.L)
    {
        if (s.Db.Users.Any(x => x.Email == email))
            return Results.BadRequest(new { error = "Этот email уже зарегистрирован" });
        var salt = RandomNumberGenerator.GetBytes(16);
        u = new User { Id = Guid.NewGuid().ToString("N"), Email = email, Salt = Convert.ToBase64String(salt), Hash = Hash(b.Password!, salt) };
        s.Db.Users.Add(u);
        s.Save();
    }
    await SignIn(c, u);
    return Results.Ok(new { email });
});

app.MapPost("/api/login", async Task<IResult> (Creds b, Store s, HttpContext c) =>
{
    var email = (b.Email ?? "").Trim().ToLowerInvariant();
    User? u;
    lock (s.L) u = s.Db.Users.FirstOrDefault(x => x.Email == email);
    if (u?.Hash == null || u.Salt == null || Hash(b.Password ?? "", Convert.FromBase64String(u.Salt)) != u.Hash)
        return Results.BadRequest(new { error = "Неверный email или пароль" });
    await SignIn(c, u);
    return Results.Ok(new { email });
});

app.MapGet("/auth/google", () => google
    ? (IResult)Results.Challenge(new AuthenticationProperties { RedirectUri = "/auth/done" }, new[] { "Google" })
    : Results.Redirect("/"));

app.MapGet("/auth/done", async Task<IResult> (HttpContext c, Store s) =>
{
    var email = c.User.FindFirstValue(ClaimTypes.Email)?.ToLowerInvariant();
    if (string.IsNullOrEmpty(email)) return Results.Redirect("/");
    User u;
    lock (s.L)
    {
        var found = s.Db.Users.FirstOrDefault(x => x.Email == email);
        if (found == null)
        {
            found = new User { Id = Guid.NewGuid().ToString("N"), Email = email };
            s.Db.Users.Add(found);
            s.Save();
        }
        u = found;
    }
    await SignIn(c, u);
    return Results.Redirect("/");
});

app.MapPost("/api/logout", async (HttpContext c) =>
{
    await c.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok();
});

// ---------- protected api ----------
var api = app.MapGroup("/api").RequireAuthorization();

api.MapGet("/me", (ClaimsPrincipal u) => new { email = u.FindFirstValue(ClaimTypes.Email) });

api.MapGet("/books", (ClaimsPrincipal u, Store s) =>
{
    lock (s.L) return s.Db.Books.Where(b => b.UserId == Uid(u)).Select(Dto).ToList();
});

api.MapPost("/books", async Task<IResult> (HttpRequest r, ClaimsPrincipal u, Store s) =>
{
    var form = await r.ReadFormAsync();
    var file = form.Files.FirstOrDefault();
    var title = form["title"].ToString().Trim();
    if (file == null || title == "" || !int.TryParse(form["pages"], out var pages) || pages < 1)
        return Results.BadRequest(new { error = "Нужны название и PDF-файл" });

    var id = Guid.NewGuid().ToString("N");
    Directory.CreateDirectory(s.FilesDir);
    await using (var fs = File.Create(Path.Combine(s.FilesDir, id + ".pdf")))
        await file.CopyToAsync(fs);

    Book b;
    lock (s.L)
    {
        b = new Book { Id = id, UserId = Uid(u), Title = title, Pages = pages, Ci = s.Db.Books.Count(x => x.UserId == Uid(u)) };
        s.Db.Books.Add(b);
        s.Save();
    }
    return Results.Ok(Dto(b));
});

api.MapGet("/books/{id}/file", IResult (string id, ClaimsPrincipal u, Store s) =>
{
    lock (s.L)
    {
        if (!s.Db.Books.Any(x => x.Id == id && x.UserId == Uid(u))) return Results.NotFound();
    }
    return Results.File(Path.Combine(s.FilesDir, id + ".pdf"), "application/pdf");
});

api.MapPost("/books/{id}/last", IResult (string id, Mark m, ClaimsPrincipal u, Store s) =>
{
    lock (s.L)
    {
        var b = s.Db.Books.FirstOrDefault(x => x.Id == id && x.UserId == Uid(u));
        if (b == null || m.Page < 1 || m.Page > b.Pages) return Results.NotFound();
        b.Last = m.Page;
        s.Save();
        return Results.Ok();
    }
});

api.MapPost("/books/{id}/read", IResult (string id, Mark m, ClaimsPrincipal u, Store s) =>
{
    lock (s.L)
    {
        var b = s.Db.Books.FirstOrDefault(x => x.Id == id && x.UserId == Uid(u));
        if (b == null || m.Page < 1 || m.Page > b.Pages) return Results.NotFound();
        if (!b.Read.Contains(m.Page))
        {
            b.Read.Add(m.Page);
            if (!s.Db.Log.TryGetValue(Uid(u), out var log))
            {
                log = new Dictionary<string, int>();
                s.Db.Log[Uid(u)] = log;
            }
            var day = m.Date != null && Regex.IsMatch(m.Date, @"^\d{4}-\d{2}-\d{2}$") ? m.Date : DateTime.Now.ToString("yyyy-MM-dd");
            log[day] = log.GetValueOrDefault(day) + 1;
            s.Save();
        }
        return Results.Ok();
    }
});

api.MapGet("/log", (ClaimsPrincipal u, Store s) =>
{
    lock (s.L)
        return s.Db.Log.TryGetValue(Uid(u), out var d) ? new Dictionary<string, int>(d) : new Dictionary<string, int>();
});

Console.WriteLine("ReadStreak запущен: http://localhost:5000" + (google ? "" : "  (Google-вход не настроен, см. README)"));
app.Run();

// ---------- модели и хранилище ----------
record Creds(string? Email, string? Password);
record Mark(int Page, string? Date);

class User { public string Id { get; set; } = ""; public string Email { get; set; } = ""; public string? Hash { get; set; } public string? Salt { get; set; } }
class Book
{
    public string Id { get; set; } = "";
    public string UserId { get; set; } = "";
    public string Title { get; set; } = "";
    public int Pages { get; set; }
    public int Last { get; set; } = 1;
    public int Ci { get; set; }
    public List<int> Read { get; set; } = new();
}
class Db
{
    public List<User> Users { get; set; } = new();
    public List<Book> Books { get; set; } = new();
    public Dictionary<string, Dictionary<string, int>> Log { get; set; } = new();
}
class Store
{
    public readonly object L = new();
    public Db Db = new();
    readonly string dir = Path.Combine(Directory.GetCurrentDirectory(), "data");
    string DbPath => Path.Combine(dir, "db.json");
    public string FilesDir => Path.Combine(dir, "files");
    public Store()
    {
        Directory.CreateDirectory(dir);
        if (File.Exists(DbPath)) Db = JsonSerializer.Deserialize<Db>(File.ReadAllText(DbPath)) ?? new Db();
    }
    public void Save()
    {
        var tmp = DbPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Db));
        File.Move(tmp, DbPath, true);
    }
}
