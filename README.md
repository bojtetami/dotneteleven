# VulnerableApp (.NET 11)

An **intentionally vulnerable** ASP.NET Core minimal API for testing SAST, SCA, secrets, container and DAST tooling.
Run it only on localhost or an isolated lab network. Never deploy it.

## Run

```bash
dotnet run                                   # needs the .NET 11 SDK
dotnet build -p:TargetFramework=net9.0       # fallback if only an older SDK is installed
```

Default URL: http://localhost:5000 (override with `ASPNETCORE_URLS`).

## Scanning

```bash
snyk test                # SCA: Newtonsoft.Json, SharpZipLib, System.IdentityModel.Tokens.Jwt
snyk code test           # SAST: injection, crypto, deserialization, secrets
snyk container test      # after docker build
snyk iac test Dockerfile
```

## Planted issues

| # | Endpoint | Weakness | CWE |
|---|----------|----------|-----|
| 1 | `GET /api/users?name=` | SQL injection | 89 |
| 2 | `GET /search?q=` | Reflected XSS | 79 |
| 3 | `GET /api/ping?host=` | OS command injection | 78 |
| 4 | `GET /api/download?file=` | Path traversal | 22 |
| 5 | `POST /api/upload` | Unrestricted file upload | 434 |
| 6 | `POST /api/unzip` | Zip slip (SharpZipLib 1.3.1) | 22 |
| 7 | `POST /api/deserialize` | Insecure deserialization (`TypeNameHandling.All`) | 502 |
| 8 | `GET /api/fetch?url=` | SSRF | 918 |
| 9 | `GET /redirect?to=` | Open redirect | 601 |
| 10 | `POST /api/xml` | XXE | 611 |
| 11 | `POST /api/register`, `GET /api/encrypt` | Unsalted MD5, DES/ECB, hardcoded key | 327/328 |
| 12 | `GET /api/reset-token` | Predictable token (`System.Random`) | 330 |
| 13 | `POST /api/login`, `GET /api/admin` | Hardcoded credentials, JWT signature never validated | 798/347 |
| 14 | `GET /api/debug/config` | Secret and environment disclosure | 200/532 |
| 15 | `GET /api/accounts/{id}` | IDOR, no authn/authz | 639 |
| 16 | `GET /api/validate?input=` | ReDoS | 1333 |

Also present: hardcoded AWS-style keys (the AWS documentation example values, not real), wide-open CORS,
developer exception page enabled everywhere, no auth or rate limiting, no security headers, and an insecure
`Dockerfile` (root user, mutable tag, secret in `ENV`, SSH port exposed).

## Vulnerable dependencies

| Package | Version | Advisories |
|---------|---------|-----------|
| Newtonsoft.Json | 12.0.1 | GHSA-5crp-9r3c-p9vr |
| SharpZipLib | 1.3.1 | GHSA-2x7h-96h5-rq84, GHSA-m22m-h4rf-pwq3, GHSA-mm6g-mmq6-53ff |
| System.IdentityModel.Tokens.Jwt | 6.10.0 | GHSA-59j7-ghrg-fj52 |

## Example payloads

```bash
curl "localhost:5000/api/users?name=x'%20OR%20'1'='1"
curl "localhost:5000/api/ping?host=127.0.0.1;id"
curl "localhost:5000/api/download?file=../Program.cs"
```
