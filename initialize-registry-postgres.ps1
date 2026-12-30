$ErrorActionPreference='Stop'
$bin=if($env:CONTENTFLOW_PG_BIN){$env:CONTENTFLOW_PG_BIN}else{'D:\datab\workflow_db\bin'}
$folder=Join-Path $PSScriptRoot '.local\registry-postgres'
if(Test-Path -LiteralPath $folder){throw 'Registry PostgreSQL directory already exists.'}
if(Get-NetTCPConnection -State Listen -LocalPort 55434 -ErrorAction SilentlyContinue){throw 'Registry port in use.'}
[IO.Directory]::CreateDirectory($folder) | Out-Null
$acl=Get-Acl -LiteralPath $folder
$acl.SetAccessRuleProtection($true,$false)
$acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
Set-Acl -LiteralPath $folder -AclObject $acl
$data=Join-Path $folder 'data'
$adminPassword=node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
$runtimePassword=node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
if($adminPassword.Length -ne 43 -or $runtimePassword.Length -ne 43){throw 'Credential generation failed.'}
[IO.File]::WriteAllText((Join-Path $folder 'admin.key'),$adminPassword)
[IO.File]::WriteAllText((Join-Path $folder 'runtime.key'),$runtimePassword)
$passwordFile=Join-Path $folder 'admin.key'
& (Join-Path $bin 'initdb.exe') -D $data -U cf_registry_admin -A scram-sha-256 "--pwfile=$passwordFile" --encoding=UTF8 --locale=C
if($LASTEXITCODE -ne 0){throw 'Registry initialization failed.'}
Add-Content -LiteralPath (Join-Path $data 'postgresql.conf') -Value @'
listen_addresses = '127.0.0.1'
port = 55434
shared_buffers = '32MB'
max_connections = 15
password_encryption = 'scram-sha-256'
'@
& (Join-Path $bin 'pg_ctl.exe') start -D $data -l (Join-Path $folder 'postgres.log') -w -t 45
if($LASTEXITCODE -ne 0){throw 'Registry startup failed.'}
