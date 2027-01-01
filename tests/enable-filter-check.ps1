# Runs Get-LockedOutAccount, the check behind `install-doppio.ps1 -EnableFilter`,
# on made-up accounts. Needs no administrator and changes nothing. CI runs it in
# Windows PowerShell 5.1, the version the installer runs in.
$ErrorActionPreference = 'Stop'

$tokens = $null; $errors = $null
$script = Join-Path (Split-Path $PSScriptRoot -Parent) 'install-doppio.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
if ($errors) { throw "install-doppio.ps1 does not parse: $($errors[0].Message)" }
$fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                               $n.Name -eq 'Get-LockedOutAccount' }, $true) | Select-Object -First 1
if (-not $fn) { throw 'Get-LockedOutAccount not found in install-doppio.ps1' }
. ([scriptblock]::Create($fn.Extent.Text))

function User($name, $rid, $source = 'Local', $enabled = $true) {
    [pscustomobject]@{ Name = $name; Enabled = $enabled; PrincipalSource = $source
                       SID = [pscustomobject]@{ Value = "S-1-5-21-1-2-3-$rid" } }
}

$users = @(
    (User 'alice' 1001)                                # enrolled
    (User 'bob'   1002)                                # not enrolled
    (User 'carol' 1003 'MicrosoftAccount')             # enrolled, but no tile
    (User 'svc'   1004)                                # not enrolled, named
    (User 'guest' 501 'Local' $false)                  # disabled
)
$enrolled = @('S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1003')

$failed = 0
function Check($what, $got, $want) {
    if ("$got" -eq "$want") { Write-Host "ok    $what" }
    else { Write-Host "FAIL  ${what}: got '$got', expected '$want'"; $script:failed++ }
}

Check 'unenrolled and Microsoft accounts are reported' `
    (@(Get-LockedOutAccount -Users $users -Enrolled $enrolled -Allowed @('SVC')) -join '; ') `
    'bob (not enrolled); carol (Microsoft account)'
Check 'named accounts are left out' `
    (@(Get-LockedOutAccount -Users $users -Enrolled $enrolled -Allowed @('svc', 'bob', 'carol')).Count) 0
Check 'nobody is allowed by default' `
    (@(Get-LockedOutAccount -Users $users -Enrolled $enrolled -Allowed @()).Count) 3

if ($failed) { exit 1 }
exit 0
