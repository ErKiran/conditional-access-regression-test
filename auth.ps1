if (-not $script:CaAuthState) {
    $script:CaAuthState = [pscustomobject]@{
        AccessToken = $null
        ExpiresOn   = $null
        TenantId    = $null
        ClientId    = $null
    }
}

function Reset-CaAccessTokenCache {
    [CmdletBinding()]
    param()

    $script:CaAuthState = [pscustomobject]@{
        AccessToken = $null
        ExpiresOn   = $null
        TenantId    = $null
        ClientId    = $null
    }
}

function Import-CaDotEnv {
    [CmdletBinding()]
    param(
        [string]$Path = ".env"
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    $lines = Get-Content -LiteralPath $Path
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("#")) {
            continue
        }

        if ($trimmed -notmatch '^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            continue
        }

        $name = $matches[1]
        $value = $matches[2].Trim()

        if (
            ($value.StartsWith('"') -and $value.EndsWith('"')) -or
            ($value.StartsWith("'") -and $value.EndsWith("'"))
        ) {
            $value = $value.Substring(1, $value.Length - 2)
        }

        Set-Item -Path ("Env:{0}" -f $name) -Value $value
    }
}

function Get-CaAccessToken {
    [CmdletBinding()]
    param(
        [string]$TenantId,

        [string]$ClientId,

        [string]$ClientSecret,

        [string]$Scope = "https://graph.microsoft.com/.default",

        [string]$EnvFilePath = ".env",

        [switch]$SkipEnvFile,

        [switch]$ForceRefresh
    )

    if (-not $SkipEnvFile) {
        Import-CaDotEnv -Path $EnvFilePath
    }

    if ([string]::IsNullOrWhiteSpace($TenantId)) {
        $TenantId = $env:CA_TENANT_ID
    }

    if ([string]::IsNullOrWhiteSpace($ClientId)) {
        $ClientId = $env:CA_CLIENT_ID
    }

    if ([string]::IsNullOrWhiteSpace($ClientSecret)) {
        $ClientSecret = $env:CA_CLIENT_SECRET
    }

    if ([string]::IsNullOrWhiteSpace($TenantId)) {
        throw "TenantId was not provided. Pass -TenantId in the command or set CA_TENANT_ID in the environment/.env."
    }

    if ([string]::IsNullOrWhiteSpace($ClientId)) {
        throw "ClientId was not provided. Pass -ClientId in the command or set CA_CLIENT_ID in the environment/.env."
    }

    if ([string]::IsNullOrWhiteSpace($ClientSecret)) {
        throw "ClientSecret was not provided. Pass -ClientSecret in the command or set CA_CLIENT_SECRET in the environment/.env."
    }

    $now = Get-Date

    $hasValidCachedToken =
        $script:CaAuthState.AccessToken -and
        $script:CaAuthState.ExpiresOn -and
        $script:CaAuthState.ExpiresOn -gt $now.AddMinutes(5) -and
        $script:CaAuthState.TenantId -eq $TenantId -and
        $script:CaAuthState.ClientId -eq $ClientId

    if (-not $ForceRefresh -and $hasValidCachedToken) {
        Write-Host ("[Get-CaAccessToken] Using cached token (expires: {0:u})" -f $script:CaAuthState.ExpiresOn)
        Write-Host ("[Get-CaAccessToken] Access object JSON: {0}" -f ($script:CaAuthState | ConvertTo-Json -Depth 5))
        return $script:CaAuthState
    }

    try {
        $tokenEndpoint = "https://login.microsoftonline.com/{0}/oauth2/v2.0/token" -f $TenantId

        $body = @{
            client_id     = $ClientId
            client_secret = $ClientSecret
            scope         = $Scope
            grant_type    = "client_credentials"
        }

        $tokenResponse = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $body -ContentType "application/x-www-form-urlencoded"

        if (-not $tokenResponse.access_token) {
            throw "Token endpoint response did not include an access_token."
        }

        $expiresInSeconds = 3600
        if ($tokenResponse.expires_in) {
            $expiresInSeconds = [int]$tokenResponse.expires_in
        }

        $newState = [pscustomobject]@{
            AccessToken = $tokenResponse.access_token
            TokenType   = $tokenResponse.token_type
            Scope       = $Scope
            ExpiresOn   = $now.AddSeconds($expiresInSeconds)
            TenantId    = $TenantId
            ClientId    = $ClientId
        }

        $script:CaAuthState = $newState

        Write-Host ("[Get-CaAccessToken] Acquired token (expires: {0:u})" -f $newState.ExpiresOn)
        Write-Host ("[Get-CaAccessToken] Access object JSON: {0}" -f ($newState | ConvertTo-Json -Depth 5))
        return $script:CaAuthState
    }
    catch {
        Write-Error ("[Get-CaAccessToken] Failed to acquire token for tenant '{0}' and client '{1}'. {2}" -f $TenantId, $ClientId, $_.Exception.Message)
        throw
    }
}