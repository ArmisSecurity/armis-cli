@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # -DryRun is the script's what-if; its functions are internal steps, not cmdlets.
        'PSUseShouldProcessForStateChangingFunctions'
    )
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}
