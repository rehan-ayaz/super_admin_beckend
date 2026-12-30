

$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$backend=Join-Path $root 'contentflow-backend'
$front=Join-Path $root 'contentflow-frontend'
$local=Join-Path $root '.local'
if (-not $env:CF_MASTER_ROOT) { $env:CF_MASTER_ROOT = Join-Path (Split-Path $root -Parent) 'contentflow' }
$env:CF_DEMO_PG_ADMIN=Join-Path $local 'credentials-demo-postgres-admin.json'
$db=Join-Path $local 'platform-registry.sqlite'
$registry=Join-Path $local 'registry-postgres'
if(-not (Test-Path -LiteralPath "$registry\active") -and -not (Test-Path -LiteralPath $db)){throw 'Registry is missing.'}
if(-not (Test-Path -LiteralPath (Join-Path $backend 'dist\server.js'))){throw 'Build the backend first.'}
if(-not (Test-Path -LiteralPath (Join-Path $front '.next\BUILD_ID'))){throw 'Build the frontend first.'}
$ports=Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -in 3002,4002
if($ports){throw 'Port 3002 or 4002 is already occupied. No process was changed.'}
if(Test-Path -LiteralPath "$registry\active"){
 $pgBin=if($env:CONTENTFLOW_PG_BIN){$env:CONTENTFLOW_PG_BIN}else{'D:\datab\workflow_db\bin'}
 $ctl=Join-Path $pgBin 'pg_ctl.exe'
 if(!(Test-Path "$registry\data\PG_VERSION") -or !(Test-Path "$registry\runtime.key")){throw 'Incomplete PostgreSQL registry.'}
 & $ctl status -D "$registry\data" | Out-Null
 if($LASTEXITCODE -ne 0){
  if(Get-NetTCPConnection -State Listen -LocalPort 55434 -ErrorAction SilentlyContinue){throw 'Registry port occupied.'}
  & $ctl start -D "$registry\data" -l "$registry\postgres.log" -w -t 45
  if($LASTEXITCODE -ne 0){throw 'Registry PostgreSQL startup failed.'}
 }
}
$pgCfg=Join-Path $local 'credentials-demo-postgres.json'
if(Test-Path -LiteralPath $pgCfg){
 $pgData=Join-Path $local 'postgres-data';$pgBin=$env:CONTENTFLOW_PG_BIN;if(-not $pgBin){$pgBin='D:\datab\workflow_db\bin'}
 if(-not (Test-Path -LiteralPath (Join-Path $pgData 'PG_VERSION'))){throw 'Dedicated PostgreSQL data is missing; no fallback.'}
 & (Join-Path $pgBin 'pg_ctl.exe') status -D $pgData | Out-Null
 if($LASTEXITCODE -ne 0){
  if(Get-NetTCPConnection -State Listen -LocalPort 55433 -ErrorAction SilentlyContinue){throw 'Dedicated PostgreSQL port occupied.'}
  & (Join-Path $pgBin 'pg_ctl.exe') start -D $pgData -l (Join-Path $local 'postgres-demo.log') -w -t 45
  if($LASTEXITCODE -ne 0){throw 'Dedicated PostgreSQL startup failed.'}
 }
 $env:CF_DEMO_PG_CONFIG=$pgCfg
}else{
 # Legacy demo fixtures are optional; managed site provisioning is independent.
 Remove-Item Env:CF_DEMO_PG_CONFIG -ErrorAction SilentlyContinue
 Remove-Item Env:CF_DEMO_PG_ADMIN -ErrorAction SilentlyContinue
}
$env:SUPER_ADMIN_DB_PATH=$db
$smtp=Join-Path $local 'credentials-super-admin-smtp.json'
if(Test-Path -LiteralPath $smtp){$env:SUPER_ADMIN_SMTP_CONFIG=$smtp}
$env:SUPER_ADMIN_ORIGIN='http://127.0.0.1:3002'
$env:SUPER_ADMIN_HOST='127.0.0.1'
$env:SUPER_ADMIN_PORT='4002'
$env:NODE_ENV='development'
$env:NEXT_TELEMETRY_DISABLED='1'
$node=(Get-Command node.exe).Source
Start-Process -FilePath $node -ArgumentList 'dist/server.js' -WorkingDirectory $backend -WindowStyle Hidden -RedirectStandardOutput (Join-Path $local 'backend.log') -RedirectStandardError (Join-Path $local 'backend-error.log')
$env:NODE_ENV='production'
Start-Process -FilePath $node -ArgumentList 'node_modules/next/dist/bin/next','start','--hostname','127.0.0.1','--port','3002' -WorkingDirectory $front -WindowStyle Hidden -RedirectStandardOutput (Join-Path $local 'frontend.log') -RedirectStandardError (Join-Path $local 'frontend-error.log')
Write-Output 'Local processes started; open http://127.0.0.1:3002 after health check.'
