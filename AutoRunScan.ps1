# Получаем автозагрузки
$startupItems = Get-CimInstance Win32_StartupCommand

# Функция: извлечь путь к exe
function Get-ExecutablePath($command) {
    $cmd = $command.Trim()

    if ($cmd.StartsWith('"')) {
        return ($cmd -split '"')[1]
    } else {
        return ($cmd -split ' ')[0]
    }
}

# Функция: проверить ACL
function Check-WeakACL($path) {
    try {
        $acl = icacls $path 2>$null

        if ($acl -match "BUILTIN\\Users:\(F\)" -or
            $acl -match "Everyone:\(F\)" -or
            $acl -match "Authenticated Users:\(F\)") {
            return $acl
        }
    } catch {}
    return $null
}

foreach ($item in $startupItems) {
    try {
        $exePath = Get-ExecutablePath $item.Command

        if (-not (Test-Path $exePath)) { continue }

        # Проверяем файл
        $fileAcl = Check-WeakACL $exePath

        # Проверяем папку
        $dir = Split-Path $exePath -Parent
        $dirAcl = Check-WeakACL $dir

        if ($fileAcl -or $dirAcl) {

            # Проверка: запускается ли от привилегированного юзера
            $isHighPriv = $item.User -match "Administrator|SYSTEM|Public"

            Write-Host "=== VULNERABLE AUTORUN ===" -ForegroundColor Red
            Write-Host "Name  : $($item.Name)"
            Write-Host "User  : $($item.User)"
            Write-Host "Path  : $exePath"

            if ($isHighPriv) {
                Write-Host "Privilege Context: HIGH (Potential PrivEsc)" -ForegroundColor Yellow
            } else {
                Write-Host "Privilege Context: LOW"
            }

            if ($fileAcl) {
                Write-Host "`n[!] Weak FILE permissions:"
                Write-Host $fileAcl
            }

            if ($dirAcl) {
                Write-Host "`n[!] Weak DIRECTORY permissions:"
                Write-Host $dirAcl
            }

            Write-Host "--------------------------------------`n"
        }

    } catch {
        continue
    }
}