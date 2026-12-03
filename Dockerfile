# INTENTIONALLY INSECURE, for container/IaC scanner testing.
FROM mcr.microsoft.com/dotnet/sdk:11.0
# VULN: unpinned/mutable tag, full SDK image in runtime, runs as root
WORKDIR /app
COPY . .
ENV DB_PASSWORD=P@ssw0rd!
RUN dotnet publish -c Release -o /out
EXPOSE 80 22
ENV ASPNETCORE_URLS=http://0.0.0.0:80
ENTRYPOINT ["dotnet", "/out/VulnerableApp.dll"]
