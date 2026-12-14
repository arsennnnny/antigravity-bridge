# Antigravity Bridge — Windows Installer (PowerShell 5.1 / 7+)
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
#   (Optionally pass -AllowedOrigin "https://your-user.github.io" -Port 8787)

param(
  [string]$AllowedOrigin = "https://arsennnnny.github.io",
  [int]$Port = 8787
)

$ErrorActionPreference = "Stop"

Write-Host "`n=== Antigravity Bridge — Windows Setup ===" -ForegroundColor Cyan

# 1. Verify Node.js >= 22
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Write-Error "Node.js не найден. Установите Node.js 22+ LTS: winget install OpenJS.NodeJS.LTS"
  exit 1
}

$nodeVersionRaw = (& node -v).Trim()
$major = [int]($nodeVersionRaw.TrimStart('v').Split('.')[0])
if ($major -lt 22) {
  Write-Error "Требуется Node.js >= 22 (обнаружен $nodeVersionRaw). Обновите: winget install OpenJS.NodeJS.LTS"
  exit 1
}
Write-Host "[OK] Node.js $nodeVersionRaw ($($nodeCmd.Source))" -ForegroundColor Green

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
  # 2. Configure login + password + Google Authenticator 2FA if not configured yet
  $authDir = Join-Path $env:USERPROFILE ".config\antigravity-bridge"
  $authFile = Join-Path $authDir "auth.json"

  if (-not (Test-Path $authFile)) {
    Write-Host "`nЗапускаю мастер настройки логина, пароля и Google Authenticator..." -ForegroundColor Yellow
    & node (Join-Path $repoRoot "server\setup.mjs")
    if ($LASTEXITCODE -ne 0) {
      throw "Настройка учётных данных не завершена."
    }
  } else {
    Write-Host "[OK] Найден существующий $authFile" -ForegroundColor Green
  }

  # 3. Restrict NTFS permissions on auth.json to current Windows user only (by SID)
  if (Test-Path $authDir) {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentSid = $identity.User.Value
    & icacls $authDir /inheritance:r /grant:r "*${currentSid}:(OI)(CI)F" | Out-Null
    Write-Host "[OK] Права NTFS ограничены только для $($identity.Name)" -ForegroundColor Green
  }

  # 4. Register Antigravity 2 sidecar
  $env:BRIDGE_ALLOWED_ORIGINS = $AllowedOrigin
  $env:BRIDGE_PORT = "$Port"
  & node (Join-Path $repoRoot "server\register-sidecar.mjs")
  if ($LASTEXITCODE -ne 0) {
    throw "Не удалось зарегистрировать sidecar."
  }

  # 5. Check Tailscale availability for permanent HTTPS Funnel
  $tsCmd = Get-Command tailscale -ErrorAction SilentlyContinue
  Write-Host "`n=== Следующие шаги ===" -ForegroundColor Cyan
  Write-Host "1. Перезапустите Antigravity 2 (sidecar поднимется сам на http://127.0.0.1:$Port)."
  if ($tsCmd) {
    Write-Host "2. Включите постоянный HTTPS-адрес через Tailscale Funnel (в окне PowerShell от администратора):"
    Write-Host "   tailscale up" -ForegroundColor White
    Write-Host "   tailscale funnel --bg --https=443 http://127.0.0.1:$Port" -ForegroundColor White
    Write-Host "   tailscale funnel status" -ForegroundColor White
  } else {
    Write-Host "2. Установите Tailscale (бесплатный постоянный HTTPS без своего домена):"
    Write-Host "   winget install Tailscale.Tailscale" -ForegroundColor White
    Write-Host "   Затем выполните:" -ForegroundColor White
    Write-Host "   tailscale up" -ForegroundColor White
    Write-Host "   tailscale funnel --bg --https=443 http://127.0.0.1:$Port" -ForegroundColor White
  }
  Write-Host "3. Откройте $AllowedOrigin/antigravity-bridge/ на телефоне и войдите." -ForegroundColor Green
} finally {
  Pop-Location
}
