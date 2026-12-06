<#
  CredentialGuard — Intune platform script / remediation (run as SYSTEM, 64-bit).
  Writes the Chrome (and optionally Edge) 3rd-party extension policy.
  Idempotent: safe to run repeatedly.
#>
$ErrorActionPreference = 'Stop'
$ExtensionId = 'EXTENSIONIDREPLACEME'
$Policy = [ordered]@{
  orgId                  = 'org_12345'
  orgName                = 'Acme Corp'
  apiEndpoint            = 'https://ingest.credentialguard.example/v1/events'
  apiKey                 = 'REPLACE_WITH_WRITE_ONLY_INGEST_KEY'
  allowUserBypass        = $false
  slackWebhookUrl        = 'https://hooks.slack.com/services/T000/B000/REPLACE'
  approvedDomains        = @('acme.okta.com', 'login.microsoftonline.com', 'accounts.google.com', 'acme.com', 'acme.sharepoint.com')
  protectedLoginDomains  = @('acme.okta.com')
  protectedBrandKeywords = @('acme', 'acmecorp')
  includeFullUrl         = $false
  reportUserEmail        = $true
}
$Browsers = @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')

foreach ($root in $Browsers) {
  $base = Join-Path $root "3rdparty\extensions\$ExtensionId\policy"
  if (Test-Path $base) { Remove-Item $base -Recurse -Force }
  New-Item -Path $base -Force | Out-Null
  foreach ($k in $Policy.Keys) {
    $v = $Policy[$k]
    if ($v -is [array]) {
      $sub = Join-Path $base $k
      New-Item -Path $sub -Force | Out-Null
      for ($i = 0; $i -lt $v.Count; $i++) { New-ItemProperty -Path $sub -Name ($i + 1) -Value $v[$i] -PropertyType String -Force | Out-Null }
    } elseif ($v -is [bool]) {
      New-ItemProperty -Path $base -Name $k -Value ([int]$v) -PropertyType DWord -Force | Out-Null
    } else {
      New-ItemProperty -Path $base -Name $k -Value $v -PropertyType String -Force | Out-Null
    }
  }
}
Write-Output "CredentialGuard policy written for $ExtensionId"
