param([string]$PgBin=$env:CONTENTFLOW_PG_BIN)
$ErrorActionPreference='Stop'
if(-not $PgBin){$PgBin='D:\datab\workflow_db\bin'}
foreach($exe in 'initdb.exe','pg_ctl.exe','pg_isready.exe'){if(-not (Test-Path -LiteralPath (Join-Path $PgBin $exe))){throw 'Install PostgreSQL binaries or set CONTENTFLOW_PG_BIN.'}}
$root=$PSScriptRoot;$local=Join-Path $root '.local';$data=Join-Path $local 'postgres-data'
$cfg=Join-Path $local 'credentials-demo-postgres.json';$admin=Join-Path $local 'credentials-demo-postgres-admin.json'
$port=55433
[IO.Directory]::CreateDirectory($local)|Out-Null
function Private-Write([string]$path,[string]$value){
 $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$stream.Dispose()
 $acl=Get-Acl -LiteralPath $path;$acl.SetAccessRuleProtection($true,$false)
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'));Set-Acl -LiteralPath $path -AclObject $acl
 [IO.File]::WriteAllText($path,$value)
}
function Secret { $s=node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))";if($LASTEXITCODE -ne 0 -or $s.Length -lt 32){throw 'Secret generation failed'};return $s }
if(-not (Test-Path -LiteralPath (Join-Path $data 'PG_VERSION'))){
 if(Test-Path -LiteralPath $data){throw 'Unexpected existing postgres-data; do not overwrite.'}
 if(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue){throw 'Dedicated demo port occupied; no external cluster will be used.'}
 if((Test-Path -LiteralPath $cfg) -or (Test-Path -LiteralPath $admin)){throw 'Existing credentials found without initialized cluster; inspect recovery manually.'}
 $config=@{host='127.0.0.1';port=$port;sites=@{'example-blog'=@{database='contentflow_demo_a';user='cf_demo_a_reader';password=(Secret)};'tech-journal'=@{database='contentflow_demo_b';user='cf_demo_b_reader';password=(Secret)}}}
 $super=@{host='127.0.0.1';port=$port;database='postgres';user='cf_demo_admin';password=(Secret)}
 Private-Write $cfg ($config|ConvertTo-Json -Depth 5)
 Private-Write $admin ($super|ConvertTo-Json)
 $pw=Join-Path $local 'pg-init-password.tmp';Private-Write $pw ($super.password+"`n")
 try{
  & (Join-Path $PgBin 'initdb.exe') -D $data -U cf_demo_admin -A scram-sha-256 --pwfile=$pw --encoding=UTF8 --no-locale
  if($LASTEXITCODE -ne 0){throw 'initdb failed; preserve incomplete cluster and inspect.'}
 }finally{Remove-Item -LiteralPath $pw -ErrorAction SilentlyContinue}
 Add-Content -LiteralPath (Join-Path $data 'postgresql.conf') -Value @'
listen_addresses = '127.0.0.1'
port = 55433
shared_buffers = '32MB'
max_connections = 20
password_encryption = 'scram-sha-256'
'@
}
if(-not (Test-Path -LiteralPath $cfg) -or -not (Test-Path -LiteralPath $admin)){throw 'Dedicated cluster credentials missing.'}
& (Join-Path $PgBin 'pg_ctl.exe') status -D $data | Out-Null
if($LASTEXITCODE -ne 0){
 if(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue){throw 'Demo port occupied by another server.'}
 & (Join-Path $PgBin 'pg_ctl.exe') start -D $data -l (Join-Path $local 'postgres-demo.log') -w -t 45
 if($LASTEXITCODE -ne 0){throw 'Dedicated PostgreSQL could not start.'}
}
$env:CF_DEMO_PG_CONFIG=$cfg;$env:CF_DEMO_PG_ADMIN=$admin;$env:SUPER_ADMIN_DB_PATH=Join-Path $local 'platform-registry.sqlite'
Push-Location (Join-Path $root 'contentflow-backend')
try{node dist/scripts/seed-postgres.js;if($LASTEXITCODE -ne 0){throw 'PostgreSQL demo initialization failed.'}}finally{Pop-Location;Remove-Item Env:CF_DEMO_PG_ADMIN -ErrorAction SilentlyContinue}
