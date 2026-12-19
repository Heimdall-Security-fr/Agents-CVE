# ============================================================
# Build Heimdall Windows Agent — Génère HeimdallAgent.exe
# Exécuter en PowerShell (idéalement en admin)
# ============================================================

$ErrorActionPreference = "Stop"

Write-Host "🛡️  Heimdall Agent — Build Windows (.exe)" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan

# ── 1. Vérifier Python ──────────────────────────────────────
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "❌ Python introuvable. Installation via winget..." -ForegroundColor Yellow
    winget install Python.Python.3.12 --silent --accept-source-agreements --accept-package-agreements
    $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine")
}

$pyVer = python --version 2>&1
Write-Host "✅ $pyVer" -ForegroundColor Green

# ── 2. Installer les dépendances ────────────────────────────
Write-Host "`n📦  Installation des dépendances..." -ForegroundColor Cyan
# Mêmes versions que la construction officielle (server/Dockerfile) et que le test sur
# un vrai Windows (.github/workflows/windows-agent.yml) ; Python 3.12 recommandé.
pip install --quiet "pyinstaller==6.22.3" "requests==2.34.2" "pillow==13.0.0" "pystray==0.19.5"
# Analyse YARA de la surveillance : facultative, l'agent fonctionne sans
pip install --quiet --only-binary=:all: "yara-python==4.5.4"
if ($LASTEXITCODE -ne 0) { Write-Host "⚠ yara-python indisponible : agent sans analyse YARA" -ForegroundColor Yellow }

# ── 3. Logo + icône .ico générée depuis le logo Heimdall ─────
$LogoSrc = "server\static\heimdall-logo.png"
if (-not (Test-Path $LogoSrc)) { $LogoSrc = "heimdall-logo.png" }
if (-not (Test-Path $LogoSrc)) {
    Write-Host "❌ Logo introuvable (server\static\heimdall-logo.png)." -ForegroundColor Red
    exit 1
}
if ($LogoSrc -ne "heimdall-logo.png") { Copy-Item $LogoSrc "heimdall-logo.png" -Force }

python make_icon.py heimdall-logo.png heimdall.ico

# ── 4. Build PyInstaller ─────────────────────────────────────
Write-Host "`n🔨  Compilation de l'agent..." -ForegroundColor Cyan
pyinstaller `
    --onefile `
    --windowed `
    --name "HeimdallAgent" `
    --icon "heimdall.ico" `
    --add-data "heimdall-logo.png;." `
    --hidden-import "pystray._win32" `
    --hidden-import "yara" `
    --collect-all "pystray" `
    windows_agent_tray.py
# agent.conf n'est PAS embarqué : il contient le jeton du serveur et l'exe est
# distribué à tous les postes. L'agent lit agent.conf placé à côté de l'exe.

if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Échec de la compilation." -ForegroundColor Red
    exit 1
}

Write-Host "`n✅  Compilation réussie : dist\HeimdallAgent.exe" -ForegroundColor Green

# ── 5. Copier vers le dossier static du serveur ──────────────
$StaticDir = "..\server\static"
if (Test-Path $StaticDir) {
    Copy-Item "dist\HeimdallAgent.exe" "$StaticDir\heimdall-agent.exe" -Force
    Write-Host "✅  Copié vers $StaticDir\heimdall-agent.exe" -ForegroundColor Green
    Write-Host "   → Redéployez le conteneur agent_server pour servir le .exe" -ForegroundColor Yellow
} else {
    Write-Host "ℹ️  Dossier $StaticDir introuvable. Copiez manuellement dist\HeimdallAgent.exe." -ForegroundColor Yellow
}

Write-Host "`n🎉  Build terminé !" -ForegroundColor Cyan
