// Copyright Lukas Jech 2026. All Rights Reserved.

using System;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using LoreBackend.Auth;
using LoreBackend.Database;
using LoreBackend.Server;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<LoreOptions>(builder.Configuration.GetSection("Lore"));
builder.Services.PostConfigure<LoreOptions>(options =>
{
    options.SigningKeyPath = Resolve(options.SigningKeyPath);
    options.DatabasePath = Resolve(options.DatabasePath);
    // Only resolve when set - an empty path means "use Application Default Credentials".
    if (!string.IsNullOrEmpty(options.GcpIam.CredentialsPath))
    {
        options.GcpIam.CredentialsPath = Resolve(options.GcpIam.CredentialsPath);
    }
});

LoreOptions startupOptions = builder.Configuration.GetSection("Lore").Get<LoreOptions>() ?? new LoreOptions();
bool oidcEnabled = !string.IsNullOrEmpty(startupOptions.Oidc.ClientId);

builder.Services.AddSingleton<AclEngine>();
// Registered as both a singleton (so LoreStore/Admin pages can call Resolve directly) and a
// hosted service (so its IAM-policy poll loop runs) - both resolve to the same instance.
builder.Services.AddSingleton<GcpIamService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<GcpIamService>());
builder.Services.AddSingleton<LoreStore>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<SessionStore>();
builder.Services.AddGrpc();
builder.Services.AddRazorPages();

AuthenticationBuilder authentication = builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = oidcEnabled
        ? OpenIdConnectDefaults.AuthenticationScheme
        : CookieAuthenticationDefaults.AuthenticationScheme;
}).AddCookie();

if (oidcEnabled)
{
    authentication.AddOpenIdConnect(options =>
    {
        options.Authority = startupOptions.Oidc.Authority;
        options.ClientId = startupOptions.Oidc.ClientId;
        options.ClientSecret = startupOptions.Oidc.ClientSecret;
        options.ResponseType = "code";
        options.CallbackPath = startupOptions.Oidc.CallbackPath;
        options.SaveTokens = true;
        // Keep raw inbound claim names (sub, groups, roles, ...) so ACL rules match what the IdP emits.
        options.MapInboundClaims = false;
        options.GetClaimsFromUserInfoEndpoint = true;
        options.Scope.Clear();
        foreach (string scope in startupOptions.Oidc.Scopes)
        {
            options.Scope.Add(scope);
        }

        options.TokenValidationParameters.NameClaimType = startupOptions.Oidc.NameClaim;
    });
}

builder.WebHost.ConfigureKestrel(kestrel =>
{
    X509Certificate2 certificate = LoadCertificate(startupOptions);
    kestrel.ListenAnyIP(startupOptions.GrpcPort, listen =>
    {
        listen.Protocols = HttpProtocols.Http2;
        listen.UseHttps(certificate);
    });
    kestrel.ListenAnyIP(startupOptions.HttpPort, listen => listen.Protocols = HttpProtocols.Http1);
});

WebApplication app = builder.Build();
LoreStore store = app.Services.GetRequiredService<LoreStore>();
// Skip the default admin/admin seed in OIDC mode - no local password accounts there.
if (!oidcEnabled)
{
    store.Seed();
}
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
app.MapGrpcService<UrcAuthService>();
app.MapGrpcService<RebacService>();
app.MapRazorPages();
app.MapGet("/jwks.json", (TokenService tokens) => Results.Json(tokens.GetJwks()));
app.Run();

static X509Certificate2 LoadCertificate(LoreOptions options)
{
    using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(Resolve(options.CertPath), Resolve(options.KeyPath));
    return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
}

static string Resolve(string path)
{
    return Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);
}