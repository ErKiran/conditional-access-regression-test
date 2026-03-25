BeforeAll {
    . "$PSScriptRoot/../auth.ps1"
}

Describe "Get-CaAccessToken" {
    BeforeEach {
        Reset-CaAccessTokenCache
        $script:MockTokenCounter = 0

        Mock -CommandName Invoke-RestMethod -MockWith {
            $script:MockTokenCounter++
            return [pscustomobject]@{
                access_token = "mock-token-$script:MockTokenCounter"
                token_type   = "Bearer"
                expires_in   = 3600
            }
        }
    }

    It "reuses the same cached token for the same tenant and client" {
        $auth1 = Get-CaAccessToken -TenantId "tenantA" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile
        $auth2 = Get-CaAccessToken -TenantId "tenantA" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile

        $auth1.AccessToken | Should -Be $auth2.AccessToken
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
    }

    It "gets a new token when force refresh is used" {
        $auth1 = Get-CaAccessToken -TenantId "tenantA" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile
        $auth2 = Get-CaAccessToken -TenantId "tenantA" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile -ForceRefresh

        $auth1.AccessToken | Should -Not -Be $auth2.AccessToken
        Should -Invoke Invoke-RestMethod -Times 2 -Exactly
    }

    It "gets a different token for a different tenant" {
        $auth1 = Get-CaAccessToken -TenantId "tenantA" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile
        $auth2 = Get-CaAccessToken -TenantId "tenantB" -ClientId "clientA" -ClientSecret "secretA" -SkipEnvFile

        $auth1.AccessToken | Should -Not -Be $auth2.AccessToken
        Should -Invoke Invoke-RestMethod -Times 2 -Exactly
    }
}
