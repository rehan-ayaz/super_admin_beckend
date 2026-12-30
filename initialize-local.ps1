$ErrorActionPreference='Stop'
$root=$PSScriptRoot
Push-Location (Join-Path $root 'contentflow-backend')
try {
  npm.cmd run migrate
  if($LASTEXITCODE -ne 0){throw 'Migration failed'}
  $env:SUPER_ADMIN_BOOTSTRAP_EMAIL=Read-Host 'Super Admin email'
  $secure=Read-Host 'Unique password (minimum 16 characters)' -AsSecureString
  $env:SUPER_ADMIN_BOOTSTRAP_PASSWORD=[Net.NetworkCredential]::new('', $secure).Password
  npm.cmd run bootstrap
  if($LASTEXITCODE -ne 0){throw 'Bootstrap failed'}
} finally {
  Remove-Item Env:SUPER_ADMIN_BOOTSTRAP_EMAIL -ErrorAction SilentlyContinue
  Remove-Item Env:SUPER_ADMIN_BOOTSTRAP_PASSWORD -ErrorAction SilentlyContinue
  Pop-Location
}
