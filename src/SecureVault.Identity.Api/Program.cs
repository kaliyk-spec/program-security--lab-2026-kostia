using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using SecureVault.Identity.Api.Middleware;
using SecureVault.Identity.Infrastructure.DependencyInjection;
using SecureVault.Identity.Infrastructure.Security;

var builder = WebApplication.CreateBuilder(args);

// Спільні налаштування та ключ JWT: ними підписує TokenService і перевіряє JwtBearer.
var jwtOptions = new JwtOptions();
var keyProvider = new JwtKeyProvider();

builder.Services.AddIdentityInfrastructure(builder.Configuration, keyProvider, jwtOptions);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtOptions.Issuer,
            ValidateAudience = true,
            ValidAudience = jwtOptions.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = keyProvider.SecurityKey,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            // Лише асиметричний RS256; alg=none та зміна алгоритму відхиляються (T-09).
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 }
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddControllers();

var app = builder.Build();

// Єдина обробка помилок: клієнту повертається лише код і загальне повідомлення (SP-7.7.1).
app.UseMiddleware<ExceptionHandlingMiddleware>();

app.UseAuthentication();
// Статус блокування перевіряється при КОЖНОМУ запиті, а не лише при видачі токена (SP-7.2.8, T-21).
app.UseMiddleware<ActiveAccountMiddleware>();
app.UseAuthorization();
app.MapControllers();

app.Run();
