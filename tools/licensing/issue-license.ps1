# Видача ліцензії Secure Vault Service (licensing_strategy.md §4). Потрібен OpenSSL 3.x.
# Закритий ключ зберігається ПОЗА репозиторієм; цей скрипт його лише використовує.
#
#   ./issue-license.ps1 -License C:\issued\acme\license.json -PrivateKey D:\keys\license_private.pem
#
# Підписуються точні байти файлу: після підпису license.json не можна відкривати й зберігати в редакторі
# (зміна кінців рядків чи кодування зробить підпис недійсним).
param(
    [Parameter(Mandatory)] [string] $License,
    [Parameter(Mandatory)] [string] $PrivateKey
)
$ErrorActionPreference = 'Stop'
$sig = [System.IO.Path]::ChangeExtension($License, '.sig')
$pub = Join-Path $PSScriptRoot 'license_public.pem'

openssl pkey -in $PrivateKey -pubout -out $pub
openssl dgst -sha256 -sign $PrivateKey -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -out $sig $License
if ($LASTEXITCODE -ne 0) { throw 'Підпис не створено.' }

openssl dgst -sha256 -verify $pub -signature $sig -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:auto $License
if ($LASTEXITCODE -ne 0) { throw 'Контрольна перевірка підпису не пройдена.' }
Write-Host "Видано: $License + $sig"
