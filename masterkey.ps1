$ErrorActionPreference = 'Stop'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runKey32 = 'HKCU:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$installDir = Join-Path $env:LOCALAPPDATA 'MinecraftTokenSync'
$installedExe = Join-Path $installDir 'mcsync.exe'

# 1) 먼저 재실행 경로를 끊습니다. 32비트 뷰에도 같은 값이 있을 수 있어 양쪽을 봅니다.
foreach ($k in @($runKey, $runKey32)) {
    if (Get-ItemProperty -LiteralPath $k -Name 'MinecraftTokenSync' -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -LiteralPath $k -Name 'MinecraftTokenSync'
        Write-Host "자동 실행 항목 제거됨: $k"
    }
}

# 2) 이름이 일치하는 프로세스를 모두 종료합니다. 설치본이든 빌드 폴더에서 돌린 것이든 해당됩니다.
Get-CimInstance Win32_Process -Filter "Name = 'mcsync.exe'" |
    ForEach-Object {
        Write-Host "프로세스 종료: PID $($_.ProcessId) $($_.ExecutablePath)"
        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop }
        catch { Write-Host "  이미 종료됨: PID $($_.ProcessId)" }
    }

# 핸들이 풀릴 시간을 잠깐 줍니다.
Start-Sleep -Milliseconds 400

# 3) 설치본과 설치 폴더를 지웁니다.
if (Test-Path -LiteralPath $installedExe) {
    Remove-Item -LiteralPath $installedExe -Force
    Write-Host '설치 파일 제거됨'
}
if (Test-Path -LiteralPath $installDir) {
    Remove-Item -LiteralPath $installDir -Recurse -Force
    Write-Host '설치 폴더 제거됨'
}

# 4) 프로그램이 TEMP 에 남긴 것을 지웁니다.
#    mcsync.log 는 --log 로 실행됐을 때만 생기고,
#    mcsync_<PID>_<번호>.db 는 SQLite 를 읽기 전에 뜨는 복사본입니다(비정상 종료 시 남음).
$tempLeft = Get-ChildItem -LiteralPath $env:TEMP -Filter 'mcsync*' -Force -ErrorAction SilentlyContinue
foreach ($f in $tempLeft) {
    Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
    Write-Host "임시 파일 제거됨: $($f.Name)"
}

# 5) 프리페치 항목. 관리자 권한이 없으면 조용히 건너뜁니다.
Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'Prefetch') -Filter 'MCSYNC.EXE-*.pf' `
    -Force -ErrorAction SilentlyContinue | ForEach-Object {
        try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
              Write-Host "프리페치 제거됨: $($_.Name)" }
        catch { Write-Host "프리페치 건너뜀(권한): $($_.Name)" }
    }

Write-Host '확인:'
Write-Host "  자동 실행(64): $([bool](Get-ItemProperty -LiteralPath $runKey -Name 'MinecraftTokenSync' -ErrorAction SilentlyContinue))"
Write-Host "  자동 실행(32): $([bool](Get-ItemProperty -LiteralPath $runKey32 -Name 'MinecraftTokenSync' -ErrorAction SilentlyContinue))"
Write-Host "  설치 폴더: $([bool](Test-Path -LiteralPath $installDir))"
Write-Host "  설치 파일: $([bool](Test-Path -LiteralPath $installedExe))"
Write-Host "  실행 중: $([bool](Get-CimInstance Win32_Process -Filter "Name = 'mcsync.exe'"))"
Write-Host "  임시 잔여: $([bool](Get-ChildItem -LiteralPath $env:TEMP -Filter 'mcsync*' -Force -ErrorAction SilentlyContinue))"