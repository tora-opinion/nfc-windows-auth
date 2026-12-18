# Run under an ordinary PowerShell account. Parse the installer, but do not
# dot-source it or execute its file, registration or service commands.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot '..\Install-NfcAuth.ps1'
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw ($parseErrors.Message -join '; ') }
$definition = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-NfcUpdate'
}, $true)
$update = $definition.Body.GetScriptBlock()
$command = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-NfcUpdate'
}, $true)
$blocks = @($command.CommandElements | Where-Object { $_ -is [Management.Automation.Language.ScriptBlockExpressionAst] })
if ($blocks.Count -ne 2 -or $blocks[0].Extent.Text -notmatch 'Remove-Item -LiteralPath \$dllBackup' -or
    $blocks[0].Extent.Text -notmatch 'Copy-Item -LiteralPath \$dllSource' -or
    $blocks[1].Extent.Text -notmatch 'Move-Item -LiteralPath \$dllStaged' -or
    $blocks[1].Extent.Text -notmatch 'Copy-Item -Path .*src\\\*\.py') {
    throw 'Staging must run before stop; replacement must run after it.'
}

# The only commands used by the update guard are local mocks. The script
# blocks passed to it below are also fakes, not the actual installer blocks.
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    if ($Name -ne 'NfcTestFixture') { throw 'Unexpected service' }
    if ($mode -eq 'denied') { throw 'query failed' }
    if ($mode -eq 'new') {
        $err = [Management.Automation.ErrorRecord]::new(
            [Exception]::new('missing'), 'NoServiceFoundForGivenName',
            [Management.Automation.ErrorCategory]::ObjectNotFound, $Name)
        $PSCmdlet.ThrowTerminatingError($err)
    }
    return $fixture
}
function Stop-Service {
    [CmdletBinding()] param([string]$Name, [switch]$NoWait)
    if (-not $NoWait) { throw 'Stop must use the bounded wait' }
    $trace.Add('stop')
    $fixture.Status = 'StopPending'
}
function Start-Service {
    [CmdletBinding()] param([string]$Name)
    $trace.Add('restart')
    $fixture.Status = 'Running'
}

function Test-Update([string]$mode, [string]$initial, [string]$expected, [string]$errorText = '') {
    $trace = [Collections.Generic.List[string]]::new()
    $fixture = [pscustomobject]@{Status = $initial; Mode = $mode; Trace = $trace}
    $fixture | Add-Member ScriptMethod Refresh {}
    $fixture | Add-Member ScriptMethod WaitForStatus {
        param($state, $timeout)
        $this.Trace.Add("wait-$state")
        if ($this.Mode -eq 'timeout') { $this.Mode = 'slow'; throw 'stop timeout' }
        $this.Status = $state
    }
    $failure = ''
    try {
        & $update -Name 'NfcTestFixture' -Prepare {
            $trace.Add('prepare')
            if ($mode -eq 'locked') { throw 'backup locked' }
        } -Replace {
            if ($mode -ne 'new' -and $fixture.Status -ne 'Stopped') { throw 'replacement before stop' }
            $trace.Add('replace')
            if ($mode -eq 'failed') { throw 'update failed' }
        }
    } catch { $failure = $_.Exception.GetBaseException().Message }
    if (($trace -join ',') -ne $expected -or $failure -ne $errorText) {
        throw "$mode expected [$expected] [$errorText], got [$($trace -join ',')] [$failure]"
    }
}

Test-Update ok Running 'prepare,stop,wait-Stopped,replace'
Test-Update ok StopPending 'prepare,wait-Stopped,replace'
Test-Update locked Running 'prepare' 'backup locked'
Test-Update failed Running 'prepare,stop,wait-Stopped,replace,restart,wait-Running' 'update failed'
Test-Update failed Stopped 'prepare,wait-Stopped,replace' 'update failed'
Test-Update timeout Running 'prepare,stop,wait-Stopped,wait-Stopped,restart,wait-Running' 'stop timeout'
Test-Update denied Running '' 'query failed'
Test-Update new Stopped 'prepare,replace'
Write-Host 'Installer update guard: 8 mock scenarios passed.'
